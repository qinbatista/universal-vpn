"""Build signed Apple Shortcuts. The bearer key stays out of the workflows."""
import argparse
import os
from pathlib import Path
import plistlib
import sys
from urllib.parse import urlsplit
import uuid

from processes import run

KEY_PATH = 'Universal VPN/api-key.txt'
CREATE = '新建 VPN 节点'
USAGE = 'VPN 节点流量'
REPORT = 'VPN 流量报表'


def text(value='', output=None):
    token = {'string': value}
    if output:
        token['attachmentsByRange'] = {'{' + str(len(value)) + ', 1}': output['Value']}
        token['string'] += '\ufffc'
    return {'WFSerializationType': 'WFTextTokenString', 'Value': token}


def fields(mapping):
    items = [{'WFItemType': 0, 'WFKey': text(key), 'WFValue': value} for key, value in mapping.items()]
    return {'WFSerializationType': 'WFDictionaryFieldValue', 'Value': {'WFDictionaryFieldValueItems': items}}


class Workflow:
    def __init__(self, origin):
        self.api = origin.rstrip('/') + '/universal-vpn/v1/'
        self.actions = []

    def action(self, identifier, title, **parameters):
        uid = str(uuid.uuid4()).upper()
        parameters.update(UUID=uid, CustomOutputName=title)
        self.actions.append({'WFWorkflowActionIdentifier': 'is.workflow.actions.' + identifier, 'WFWorkflowActionParameters': parameters})
        return {'WFSerializationType': 'WFTextTokenAttachment', 'Value': {'Type': 'ActionOutput', 'OutputName': title, 'OutputUUID': uid}}

    def value(self, response, key):
        return self.action('getvalueforkey', key, WFInput=response, WFDictionaryKey=key, WFGetDictionaryValueType='Value')

    def request(self, path, key, *, document=False, **payload):
        parameters = dict(WFURL=text(self.api + path), ShowHeaders=True, WFHTTPHeaders=fields({'Authorization': text('Bearer ', key)}))
        if payload:
            parameters.update(WFHTTPMethod='POST', WFHTTPBodyType='JSON', WFJSONValues=fields({k: text(output=v) for k, v in payload.items()}))
        result = self.action('downloadurl', 'VPN ' + path, **parameters)
        if document:
            return result
        error = self.value(result, 'error')
        group = str(uuid.uuid4()).upper()
        self.action('conditional', '检查返回值', GroupingIdentifier=group, WFControlFlowMode=0, WFCondition=100, WFInput={'Type': 'Variable', 'Variable': error})
        self.action('showresult', '错误提示', Text=text(output=error))
        self.action('exit', '停止运行')
        self.action('conditional', '结束检查', GroupingIdentifier=group, WFControlFlowMode=2)
        return result

    def build(self, create, *, pdf=False):
        if create:
            name = self.action('ask', '节点名称', WFAskActionPrompt='输入姓名，同名同端口可取回二维码',
                               WFInputType='Text', WFAllowsMultilineText=False)
        key_file = self.action('documentpicker.open', 'VPN 密钥文件', WFGetFilePath=KEY_PATH, WFShowFilePicker=False, WFFileErrorIfNotFound=True)
        key = self.action('detect.text', '密钥', WFInput=key_file)
        if create:
            choices = self.value(self.request('ports', key), 'choices')
            port = self.action('choosefromlist', '端口和协议', WFInput=choices, WFChooseFromListActionPrompt='选择端口和协议', WFChooseFromListActionSelectMultiple=False)
            result = self.request('nodes', key, name=name, port=port)
            uri = self.value(self.value(result, 'node'), 'uri')
            encoded = self.value(result, 'qr_png_base64')
            data = self.action('base64encode', '二维码文件', WFInput=encoded, WFEncodeMode='Decode')
            image = self.action('detect.images', 'Shadowrocket 二维码', WFInput=data)
            self.action('setclipboard', '复制 Shadowrocket 链接', WFInput=uri, WFLocalOnly=True)
            # Return the image to callers and display it on standalone runs without a Quick Look step.
            qr = text(output=image)
            self.action('output', '返回二维码', WFOutput=qr, WFNoOutputSurfaceBehavior='Respond', WFResponse=qr)
        elif pdf:
            document = self.request('usage.pdf', key, document=True)
            self.action('previewdocument', '预览流量报表', WFInput=document)
        else:
            summary = self.value(self.request('usage', key), 'summary')
            self.action('showresult', '节点流量', Text=text(output=summary))
        return {
            'WFWorkflowName': CREATE if create else REPORT if pdf else USAGE, 'WFWorkflowActions': self.actions,
            'WFWorkflowIcon': {'WFWorkflowIconGlyphNumber': 59770 if create else 59662, 'WFWorkflowIconStartColor': 463140863 if create else 946986751},
            'WFWorkflowMinimumClientVersion': 900, 'WFWorkflowMinimumClientVersionString': '900', 'WFWorkflowClientVersion': '9999',
            'WFWorkflowTypes': [], 'WFWorkflowImportQuestions': [], 'WFWorkflowInputContentItemClasses': [],
            'WFWorkflowOutputContentItemClasses': [], 'WFQuickActionSurfaces': [], 'WFWorkflowHasShortcutInputVariables': False,
        }


def sign(origin, work, output, *, report_only=False):
    url = urlsplit(origin)
    if url.scheme != 'https' or not url.hostname or url.username is not None or url.path not in ('', '/') or url.query or url.fragment:
        raise ValueError('Supply a bare HTTPS origin')
    if sys.platform != 'darwin':
        raise RuntimeError('Apple Shortcut signing requires macOS')
    variants = [(False, True)] if report_only else [(True, False), (False, False)]
    for create, pdf in variants:
        workflow = Workflow(origin).build(create, pdf=pdf)
        name = workflow['WFWorkflowName'] + '.shortcut'
        source = work / ('unsigned-' + name)
        signed = work / name
        source.write_bytes(plistlib.dumps(workflow, fmt=plistlib.FMT_BINARY))
        run(['shortcuts', 'sign', '--mode', 'anyone', '--input', source, '--output', signed], timeout=90)
        payload = signed.read_bytes()
        if not payload.startswith(b'AEA1'):
            raise RuntimeError('No signed Apple archive')
        with (output / name).open('xb') as target:
            target.write(payload)


if __name__ == '__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('origin')
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--report-only', action='store_true', help='Sign just the in-memory PDF viewer')
    args = parser.parse_args()
    sign(args.origin, args.work.resolve(strict=True), args.output.resolve(strict=True), report_only=args.report_only)

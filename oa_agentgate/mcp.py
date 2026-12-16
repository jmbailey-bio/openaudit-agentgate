"""Local static review over newline-delimited JSON-RPC. No network transport."""
from __future__ import annotations
import sys
from .scanner import inline, scan
from .safety import strict, encoded, require

VERSIONS = ('2025-11-25', '2025-06-18')
BYTES = 96 * 1024
import re


def closed(fields):
    return {'type': 'object', 'properties': fields, 'required': list(fields), 'additionalProperties': False}


def limited(size, minimum=0):
    return {'type':'string', 'minLength':minimum, 'maxLength':size}


ID = r'^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,95}$'
ENDPOINTS = ('command', 'url', 'serverUrl')
ITEM = {
    'type':'object', 'additionalProperties':False,
    'properties':{
        **{name:limited(2048, 1) for name in ENDPOINTS},
        'args':{'type':'array','items':limited(4096),'maxItems':256},
        'description':limited(8192),
        'env':{'type':'object','propertyNames':{'pattern':ID},'maxProperties':64,
               'additionalProperties':limited(2048)}},
    'oneOf':[{'required':[k]} for k in ENDPOINTS],
    'description':'One inert endpoint. Use fictional values for arguments and environment labels.'}
SERVERS = {'type':'object', 'minProperties':1, 'maxProperties':256,
           'propertyNames':{'pattern':ID}, 'additionalProperties':ITEM}
CONFIG = {'type':'object', 'oneOf':[closed({k:SERVERS}) for k in ('mcpServers','servers')],
          'description':'One map of static server definitions. Up to 64 KiB of normalized JSON. Use placeholders only.'}
REPORT = closed({'grade':{'type':'string','enum':list('ABCDF')},
                 'gate':{'type':'string','enum':['PASS','FAIL']},
                 'files':{'type':'integer','minimum':1,'maximum':512},
                 'findings':{'type':'integer','minimum':0,'maximum':50_000},
                 'blocking':{'type':'integer','minimum':0,'maximum':50_000},
                 'rules':{'type':'object','propertyNames':{'pattern':'^AG-[0-9]{3}$'},
                          'maxProperties':1000, 'additionalProperties':{'type':'integer','minimum':1,'maximum':50_000}}})
ANNOTATIONS = {'readOnlyHint':True, 'destructiveHint':False, 'idempotentHint':True, 'openWorldHint':False}
TOOLS = [
    {'name':name,'title':title,'description':description,'inputSchema':closed(fields),
     'outputSchema':REPORT,'annotations':dict(ANNOTATIONS)}
    for name,title,description,fields in (
        ('audit_mcp_server','Check one MCP configuration',
         'Review a sanitized configuration as text. Returns counts and rule IDs without starting a server or opening a URL.',
         {'config':CONFIG}),
        ('scan_agent_workspace','Check the opted-in workspace',
         'Check the launch directory with a local opt-in marker. Takes no paths. Returns counts and rule IDs without source text.',{}))]


def check_inline(data):
    # Mirror the public schema at the trust boundary, including when the client
    # skips all local validation. The scanner separately bounds normalized bytes.
    require(type(data) is dict and len(data)==1 and next(iter(data)) in ('servers','mcpServers'))
    servers=next(iter(data.values()))
    require(type(servers) is dict and 1<=len(servers)<=256)
    for name, server in servers.items():
        require(type(name) is str and re.fullmatch(ID,name) and type(server) is dict)
        require(set(server) <= set(ITEM['properties']))
        key, = [k for k in ENDPOINTS if k in server]
        require(type(server[key]) is str and 0<len(server[key])<=2048)
        desc=server.get('description','')
        require(type(desc) is str and len(desc)<=8192)
        args=server.get('args',[])
        require(type(args) is list and len(args)<=256 and all(type(a) is str and len(a)<=4096 for a in args))
        env=server.get('env',{})
        require(type(env) is dict and len(env)<=64 and all(
            type(k) is str and re.fullmatch(ID,k) and type(v) is str and len(v)<=2048 for k,v in env.items()))
    return data


def error(i, code, msg):
    return {'jsonrpc':'2.0', 'id':i, 'error':{'code':code,'message':msg}}


def reply(i, value):
    return {'jsonrpc':'2.0', 'id':i, 'result':value}


class Session:
    def __init__(self):
        self.state = 'new'
        self.calls = 0

    def handle(self, req):
        if (type(req) is not dict or req.get('jsonrpc') != '2.0' or type(req.get('method')) is not str or
            set(req) - {'jsonrpc', 'id', 'method', 'params'}):
            return error(None, -32600, 'Invalid request')
        m, p = req['method'], req.get('params', {})
        if 'id' not in req:
            if m == 'notifications/initialized' and self.state == 'negotiated' and type(p) is dict:
                self.state = 'ready'
            return None
        i = req['id']
        if type(i) not in (str,int) or len(str(i)) > 96:
            return error(None, -32600, 'Invalid request ID')
        if type(p) is not dict:
            return error(i, -32602, 'Invalid parameters')
        if m == 'ping':
            return reply(i, {})
        if m == 'initialize':
            if self.state != 'new':
                return error(i, -32600, 'Already initialized')
            version = p.get('protocolVersion')
            client = p.get('clientInfo')
            if (type(version) is not str or type(p.get('capabilities')) is not dict or type(client) is not dict
                or any(type(client.get(k)) is not str for k in ('name', 'version'))):
                return error(i, -32602, 'Incomplete initialization')
            self.state = 'negotiated'
            return reply(i, {'protocolVersion':version if version in VERSIONS else VERSIONS[0],
                             'capabilities':{'tools':{'listChanged':False}},
                             'serverInfo':{'name':'openaudit-agentgate', 'version':'1.0.0'}})
        if self.state != 'ready':
            return error(i, -32002, 'Initialization required')
        if m == 'tools/list':
            if set(p) - {'_meta'}:
                return error(i, -32602, 'Invalid list parameters')
            return reply(i, {'tools': TOOLS})
        if m != 'tools/call':
            return error(i, -32601, 'Method not found')
        n, args = p.get('name'), p.get('arguments', {})
        if (type(args) is not dict or type(n) is not str or set(p)-{'name','arguments','_meta'}
            or n not in [x['name'] for x in TOOLS]):
            return error(i, -32602, 'Unknown tool or arguments')
        if set(args) != ({'config'} if n == 'audit_mcp_server' else set()):
            return error(i, -32602, 'Unexpected arguments')
        if self.calls >= 64:
            return error(i, -32000, 'Local review budget reached')
        self.calls += 1
        try:
            result = inline(check_inline(args['config'])) if n == 'audit_mcp_server' else scan(mcp=True)
            counts = result.counts()
            return reply(i, {'content':[{'type':'text','text':encoded(counts).decode()}],
                             'structuredContent':counts, 'isError':False})
        except (ValueError, OSError, KeyError, TypeError, RecursionError, AttributeError, OverflowError, IndexError):
            return reply(i, {'isError':True, 'content':[{'type':'text',
                    'text':'Incomplete review. Check the local opt-in, input format, size and file boundaries.'}]})


def serve(stdin=None, stdout=None):
    src = stdin or sys.stdin.buffer
    dst = stdout or sys.stdout.buffer
    session = Session()
    for _ in range(256):
        line = src.readline(BYTES + 1)
        if not line:
            return 0
        if len(line) > BYTES or not line.endswith(b'\n'):
            dst.write(encoded(error(None, -32700, 'Invalid frame'))+b'\n')
            dst.flush()
            return 2
        try:
            output = session.handle(strict(line.decode('utf-8')))
        except (ValueError, RecursionError, OverflowError):
            output = error(None, -32700, 'Parse error')
        if output is not None:
            dst.write(encoded(output)+b'\n')
            dst.flush()
    return 0

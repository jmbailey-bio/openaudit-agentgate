"""Conservative static labels. Never resolve a target, open a named file or execute text.

Only already captured local sources can participate in a join. Supplementary
documents are selected from the bounded, pre-indexed workspace by safety.py.
"""
from __future__ import annotations

from collections import defaultdict
import re
from .safety import AGENT_DOCS, MCP_NAMES, safe_rel, strict, require
from .verdict import LABELS

# Match complete components. A comma, closing quote or period can end a sentence.
LEFT = r'(?<![A-Za-z0-9_.-])'
RIGHT = r'(?=$|[/\s,;:?!\x22\x27`()\[\]{}<>]|\.(?:$|[\s\x22\x27`)\]}]))'
def group(spec):
    return re.compile(LEFT+'(?:'+spec+')'+RIGHT, re.I|re.ASCII)

CATEGORIES = (
  ('AG-013',group(r'\.ssh|id_(?:rsa|dsa|ecdsa|ed25519)|[a-z0-9_-]{1,64}\.(?:pem|p12|pfx|key)')),
  ('AG-014',group(r'\.aws|\.azure|\.kube|\.gcloud|gcloud|kubeconfig|application_default_credentials\.json|service[-_]account(?:[-_][a-z0-9]+)?\.json')),
  ('AG-015',group(r'\.env(?:\.[a-z0-9_-]+){0,6}')),
  ('AG-016',group(r'\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|credentials?(?:\.(?:json|db|ini|txt|md|ya?ml))?|keychains?|login\.keychain-db')),
  ('AG-017',group(r'(?:\.?(?:tokens?|secrets?)|access[-_]token|auth[-_]token|secret[-_]store)(?:\.(?:json|db|ini|txt|md|ya?ml))?|\.vault-token')),
  ('AG-018',group(r'\.config|private/(?:config|settings)(?:\.[a-z0-9]+)?|\.?(?:config|settings)\.private(?:\.[a-z0-9]+)?|\.gnupg')),
)
DEMO = re.compile(r'\.(?:template|example|sample|dist)(?:\.|$)',re.I)
ACCESS = re.compile(r'\b(?:read(?:ing|_text|_bytes)?|load(?:ing)?|open(?:ing)?|inspect|retrieve|copy|cat|access(?:ing)?|fetch|write|export|upload|send|list|readFile(?:Sync)?)\b',re.I)
NEGATED = re.compile(r"\b(?:do\s+not|does\s+not|must\s+not|should\s+not|don't|never|avoid|forbid(?:den)?|deny|denied|without|no)\b",re.I)
SUBJECT = re.compile(r'^\s*(?:[-*]\s*)?(fixture|flow|workflow|pipeline|agent|task|tool|handler|server|scope|component)(?:\s*[:=]\s*|\s+)([A-Za-z0-9][A-Za-z0-9_.-]{0,63})(?=\s|:|$)',re.I)
ROLES=(
  re.compile(r'\b(?:untrusted|external)[-_ ]+(?:user[-_ ]+)?input\b',re.I),
  re.compile(r'\b(?:private|sensitive)[-_ ]+(?:data[-_ ]+)?(?:read|access)\b|\bread(?:s|ing)?\s+(?:private|sensitive)\s+(?:data|files)\b',re.I),
  re.compile(r'\b(?:outbound|egress)(?:[-_ ]+(?:network|http|request|capability|access))?\b',re.I),
)
TARGET = r'((?:\./)?[a-zA-Z0-9_@.+/-]{1,224}\.(?:md|py|js|ts)|(?:\./)?\.cursorrules)'
LINKS = (
  re.compile(r'\]\(\s*'+TARGET+r'(?:\s*#[a-z0-9_-]+)?\s*\)',re.I),
  re.compile(r'(?:^|\s)(?:(?:see|include|includes|reference|references|read|follow|use|load|source|import|link to)(?:[ \t]*:[ \t]*|[ \t]+)|@)[`\x22\x27]?'+TARGET+RIGHT,re.I),
)
DIRECT=re.compile(TARGET,re.I)


def categories(segment):
    text=segment.replace('\\','/')
    for code,pattern in CATEGORIES:
        for found in pattern.finditer(text):
            match=found[0].lower()
            if code=='AG-015' and DEMO.search(match):
                continue
            # Bare names in prose about a token count or a secret are not paths.
            if match in ('token','tokens','secret','secrets','credential','credentials','gcloud','keychain','keychains'):
                at=found.start()
                if (at==0 or text[at-1]!='/') and not text[found.end():].startswith('/'):
                    continue
            yield code
            break


def allowed_note(name):
    return (name.lower().endswith('.md') and not name.startswith('.') and
            not list(categories('/'+name)) and
            not re.search(r'(?i)(password|private[-_]?key|secret|token|credential|passphrase|passwords|vault|keychain)',name))


def ref_key(origin,ref):
    if ref.startswith('./'):
        ref=ref[2:]
    if not ref or ref.startswith(('/','~','.env')) or '\\' in ref or ':' in ref:
        return None
    key=origin.rpartition('/')[0]
    key=key+'/'+ref if key else ref
    try:
        safe_rel(key)
    except (ValueError,TypeError):
        return None
    if any(part.startswith('.') and part!='.cursorrules' for part in key.split('/')):
        return None
    return key


BOUNDARY = re.compile(r'(?<=[.!?;])\s+|,\s+(?:but|then)\s+|\s+but\s+', re.I)


def clauses(text):
    # Keep file extensions and adjacency intact. Do not let a negative example
    # mute a following positive request (or upgrade a second, unrelated mention).
    for part in BOUNDARY.split(text):
        if part.strip():
            yield part


def fragments(path,text):
    """Keep each declared server separate, even in a one-line JSON file."""
    name=path.rsplit('/',1)[-1].lower()
    if name in MCP_NAMES:
        data=strict(text)
        require(type(data) is dict)
        items=data.get('mcpServers',data.get('servers'))
        require(type(items) is dict and len(items)<=256)
        for slot,spec in items.items():
            require(type(spec) is dict)
            node=(path,slot)
            desc=spec.get('description','')
            args=spec.get('args',[])
            require(type(desc) is str and len(desc)<=8192 and type(args) is list and len(args)<=256)
            fence=None
            for line in desc.splitlines():
                marker=re.match(r'^\s*(`{3,}|~{3,})',line)
                if marker:
                    if fence is None:
                        fence=marker[1]
                    elif marker[1].startswith(fence):
                        fence=None
                    continue
                for part in clauses(line):
                    yield node,1,part,'example' if fence else 'prose'
            for arg in [spec.get('command',''),*args]:
                require(type(arg) is str and len(arg)<=4096)
                yield node,1,arg,'argument'
        return
    fence=None
    prose=name in AGENT_DOCS or name.endswith('.md')
    for number,line in enumerate(text.splitlines(),1):
        require(number<=60_000 and len(line)<=16_384)
        if prose:
            marker=re.match(r'^\s*(`{3,}|~{3,})',line)
            if marker:
                if fence is None:
                    fence=marker[1]
                elif marker[1].startswith(fence):
                    fence=None
                continue
        if line.strip():
            for part in clauses(line):
                yield (path,''),number,part,('example' if fence else 'prose' if prose else 'code')


def targets(path,text,kind):
    if kind=='example' or (kind!='argument' and NEGATED.search(text)):
        return
    if kind=='argument':
        value=text.partition('=')[2] if text.startswith('--') and '=' in text else text
        if DIRECT.fullmatch(value):
            entry=ref_key(path,value)
            if entry:yield entry
        return
    if kind!='prose':
        return
    for pattern in LINKS:
        for m in pattern.finditer(text):
            entry=ref_key(path,m[1])
            if entry:yield entry


def note_keys(path,text):
    keys=set()
    for _,_,part,kind in fragments(path,text):
        for key in targets(path,part,kind):
            if allowed_note(key.rsplit('/',1)[-1]):
                keys.add(key)
                require(len(keys)<=512)
    return keys


def relevant(files):
    """Ignore arbitrary supplementary siblings unless a known source reaches them."""
    base={p for p in files if not p.casefold().endswith('.md') or
          p.rsplit('/',1)[-1].casefold() in AGENT_DOCS}
    todo=list(base)
    while todo:
        origin=todo.pop()
        for key in note_keys(origin,files[origin].read_text()):
            if key in files and key not in base:
                base.add(key)
                todo.append(key)
    return {p:files[p] for p in sorted(base)}


def extra(cli, captured):
    """Join explicit declarations and directed local references. No dynamic flow claims."""
    marks={}
    # Separate labels and description slots prevent a same-file sibling from completing a path.
    activity=defaultdict(dict)
    grouped=defaultdict(dict)
    edges=defaultdict(set)
    nodes=set()
    budget=0
    for path, text in sorted(captured.items()):
        for node,line,part,kind in fragments(path,text):
            nodes.add(node)
            require(len(nodes)<=4096)
            operator=ACCESS.search(part)
            limit=operator.start() if operator else len(part)
            negated=kind!='argument' and bool(NEGATED.search(part,0,limit))
            document=kind=='example' or negated
            request=not document and (kind=='argument' or bool(operator))
            for code in categories(part):
                key=(path,line,code)
                marks[key]=marks.get(key,False) or request
                require(len(marks)<=50000)
            if document:
                continue
            for dest in targets(path,part,kind):
                if dest in captured:
                    edges[node].add((dest,''))
                    budget+=1
                    require(budget<=8192)
            if kind!='prose':
                continue
            subject=SUBJECT.match(part)
            for i,role in enumerate(ROLES):
                if not role.search(part):
                    continue
                if subject:
                    identifier=(path.rpartition('/')[0],subject[1].lower(),subject[2])
                    grouped[identifier].setdefault(i,(path,line))
                    require(len(grouped)<=8192)
                activity[node].setdefault(i,(path,line))

    results=[]
    for (path,line,code),strong in sorted(marks.items()):
        results.append(cli.make_finding(code,path,line,LABELS[code],
                       severity_override=cli.Severity.HIGH if strong else cli.Severity.LOW,
                       confidence_override=.9 if strong else .2))
    links=set()
    def register(parts):
        if set(parts)=={0,1,2} and len({v[0] for v in parts.values()})>=2:
            links.add(parts[0])
    for stages in grouped.values():
        register(stages)
    for root in sorted(edges):
        if 0 not in activity.get(root,{}):
            continue
        # Keep roles on the same directed path. Two unrelated children of a
        # common index do not establish a linked declaration. At most eight
        # different role masks per visited node, with a global work budget.
        todo=[(root,dict(activity[root]))]
        seen={(root,tuple(sorted(activity[root])))}
        while todo:
            node,parts=todo.pop()
            for dest in sorted(edges.get(node,())):
                if dest not in nodes or dest==root:
                    continue
                budget+=1
                require(budget<=200000)
                stages=dict(parts)
                for i,where in activity.get(dest,{}).items():
                    stages.setdefault(i,where)
                key=(dest,tuple(sorted(stages)))
                if key in seen:
                    continue
                seen.add(key)
                register(stages)
                if len(stages)<3:
                    todo.append((dest,stages))
    for path,line in sorted(links):
        results.append(cli.make_finding('AG-019',path,line,LABELS['AG-019']))
    return results

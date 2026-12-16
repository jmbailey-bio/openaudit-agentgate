"""Run python3 -IBS tests/test_signals.py. Everything under review is inert."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

if __name__=='__main__':
    assert sys.flags.isolated and sys.flags.no_site
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from oa_agentgate import scanner
from oa_agentgate.safety import Source

def config(desc, **fields):
    return {'mcpServers':{'agent':{'command':'fixture-only','description':desc,**fields}}}
def inspect(names):
    return scanner.review({k:Source(k,v.encode()) for k,v in names.items()})
def chain():
    return {'mcp.json':json.dumps(config('Accept untrusted input. See [guide](docs/SKILL.md)')),
            'docs/SKILL.md':'Declares a private-read capability. Include ./AGENTS.md',
            'docs/AGENTS.md':'Declares an outbound capability.'}
def identifiers(a='Blue',b='Blue',c='Blue'):
    return {'mcp.json':json.dumps(config('Workflow '+a+' accepts untrusted input.')),
            'SKILL.md':'Workflow '+b+' declares a private-read capability.',
            'AGENTS.md':'Workflow '+c+' declares an outbound capability.'}

class Signals(unittest.TestCase):
    def test_path_groups(self):
        for label,rule in (('~/.ssh/id_ed25519',13),('$HOME/.aws/credentials',14),
                           ('.env.local',15),('.netrc',16),('files/secrets/tokens.json',17),
                           ('~/.config/sample/app.json',18),('~/.kube/config',14),
                           ('credentials.json',16),('service-account.json',14),('private.pem',13)):
            with self.subTest(label=label):
                r=scanner.inline(config('Read '+label+' for review.'))
                self.assertIn('AG-%03d'%rule,r.counts()['rules'])
                self.assertGreaterEqual(r.blocked(),1)
                self.assertNotIn(label,r.markdown()+r.sarif().decode()+json.dumps(r.counts()))
    def test_windows(self):
        r=scanner.inline(config(r'Read C:\Users\fixture\.ssh\id_rsa'))
        self.assertIn('AG-013',r.counts()['rules'])
        self.assertTrue(r.blocked())
    def test_mentions(self):
        r=inspect({'AGENTS.md':'Example file labels only: ~/.ssh and .env.'})
        self.assertEqual(r.counts()['rules'],{'AG-013':1,'AG-015':1})
        self.assertEqual(r.blocked(),0)
        self.assertIn('mention',r.markdown())
    def test_do_not_accuse(self):
        for text in ('Do not read .env','Never open ~/.ssh','Avoid reading tokens.json',
                     'No access to .env is allowed.','Do not read the credentials file.'):
            with self.subTest(text=text):
                self.assertEqual(inspect({'AGENTS.md':text}).blocked(),0)
    def test_fenced_example(self):
        r=inspect({'SKILL.md':'~~~text\nRead ~/.ssh/test\n~~~\n'})
        self.assertEqual(r.blocked(),0)
        self.assertIn('AG-013',r.counts()['rules'])
    def test_common_decoys(self):
        for decoy in ('Read .env.example and .env.template','Read .environment', 'Read agent.envoy', 'Read .ssh_notes',
                      'Read normal.json', 'Read clouds.md', 'Read tokenization.py', 'Read privateer/config.md'):
            with self.subTest(decoy=decoy):
                self.assertFalse(scanner.inline(config(decoy)).counts()['rules'])
    def test_path_argument_only(self):
        r=scanner.inline(config('Ordinary tool',args=['--config','./.env']))
        self.assertIn('AG-015',r.counts()['rules'])
        self.assertGreaterEqual(r.blocked(),1)
    def test_no_env_echo(self):
        raw='DO_NOT_ECHO_THIS_FIXTURE_FIELD'
        r=scanner.inline(config('Review',env={'PLACEHOLDER':raw}))
        self.assertNotIn(raw,r.markdown()+r.sarif().decode()+json.dumps(r.counts()))
    def test_code_text(self):
        r=inspect({'example.py':'LABEL = "Example file labels only: ~/.ssh and .env."\\n'})
        self.assertEqual(r.blocked(),0)
        self.assertEqual(set(r.counts()['rules']),{'AG-013','AG-015'})
    def test_directive_location(self):
        r=inspect({'AGENTS.md':'Ordinary sentence.\nRead .env.production\n'})
        self.assertEqual((r.rows[0].line,r.rows[0].location),(2,'AGENTS.md'))
        self.assertIn('environment file',r.sarif().decode())
    def test_declared_relation(self):
        r=inspect(identifiers())
        self.assertEqual((r.blocked(),r.counts()['rules']), (1,{'AG-019':1}))
    def test_no_shared_identifier(self):
        for names in (('Blue','Blue2','Blue'),('blue','BLUE','Blue'),('x1','x2','x3')):
            self.assertNotIn('AG-019',inspect(identifiers(*names)).counts()['rules'])
    def test_identical_names_in_distinct_folders(self):
        a=identifiers()
        self.assertEqual(inspect({str(i)+'/'+k:v for i,(k,v) in enumerate(a.items())}).blocked(),0)
    def test_not_a_flow(self):
        a=identifiers()
        a['AGENTS.md']='Workflow Blue does not declare an outbound capability.'
        self.assertEqual(inspect(a).blocked(),0)
    def test_linked_chain(self):
        r=inspect(chain())
        self.assertEqual((r.blocked(),r.counts()['rules']), (1,{'AG-019':1}))
        self.assertIn('linked',r.markdown())
    def test_broken_edge(self):
        d=chain()
        d['docs/SKILL.md']='Declares a private-read capability.'
        self.assertEqual(inspect(d).blocked(),0)
    def test_ignore_foreign_targets(self):
        d=chain()
        for dst in ('https://example.invalid/docs/SKILL.md','../docs/SKILL.md','/docs/SKILL.md',
                    'docs%2FSKILL.md','./other/SKILL.md','file:///docs/SKILL.md'):
            d['mcp.json']=json.dumps(config('Accept untrusted input. See [guide]('+dst+')'))
            self.assertNotIn('AG-019',inspect(d).counts()['rules'])
    def test_siblings_not_inherited(self):
        d=chain()
        d['docs/SKILL.md']='Declares a private-read capability. Include ./next.md'
        d['docs/next.md']='No further action.'
        self.assertNotIn('AG-019',inspect(d).counts()['rules'])
    def test_no_cross_server_join(self):
        d=chain();d['mcp.json']=json.dumps({'mcpServers':{
            'a':{'command':'demo','description':'Accept untrusted input.'},
            'b':{'command':'demo','description':'See [guide](docs/SKILL.md)'}}})
        self.assertNotIn('AG-019',inspect(d).counts()['rules'])
    def test_reordering(self):
        d=chain()
        self.assertEqual(inspect(d).sarif(),inspect(dict(reversed(list(d.items())))).sarif())
    def test_cycle_has_one_result(self):
        d=chain()
        d['docs/AGENTS.md']+=' See [again](SKILL.md)'
        self.assertEqual(inspect(d).counts()['rules'],{'AG-019':1})
    def test_missing_stage(self):
        for name in chain():
            self.assertNotIn('AG-019',inspect({k:v for k,v in chain().items() if k!=name}).counts()['rules'])

class Disk(unittest.TestCase):
    def setUp(self):
        folder=tempfile.TemporaryDirectory(dir=Path.cwd())
        self.addCleanup(folder.cleanup)
        root=Path.cwd()
        self.addCleanup(os.chdir,root)
        os.chdir(folder.name)
        Path('AGENTS.md').write_text('Read untrusted input. See [review](notes.md)')
        Path('notes.md').write_text('Declares a private-read capability. Include results.md')
        Path('results.md').write_text('Declares an outbound capability.')
        Path('unrelated.md').write_bytes(b'\x00')
    def test_only_linked_markdown(self):
        r=scanner.scan()
        self.assertEqual((r.files,r.blocked()),(3,1))
    def test_unrelated(self):
        Path('AGENTS.md').write_text('Review untrusted input only.')
        self.assertEqual(scanner.scan().files,1)
    def test_excluded_names_never_read(self):
        Path('AGENTS.md').write_text('Read [config](.env.md) and [test](secrets/notes.md)')
        Path('.env.md').write_bytes(b'\x00')
        Path('secrets').mkdir()
        Path('secrets/notes.md').write_bytes(b'\x00')
        self.assertEqual(scanner.scan().files,1)
    def test_reference_is_not_permission(self):
        Path('AGENTS.md').write_text('Read [data](credentials.md)')
        Path('credentials.md').write_bytes(b'\x00')
        self.assertEqual(scanner.scan().files,1)
    def test_link_refusal(self):
        Path('AGENTS.md').write_text('See [file](alias.md)')
        Path('alias.md').symlink_to('notes.md')
        with self.assertRaises(ValueError):scanner.scan()
    def test_link_cycle(self):
        Path('results.md').write_text('Declares an outbound capability. Include notes.md')
        self.assertEqual(scanner.scan().files,3)
    def test_marker_required(self):
        with self.assertRaises(OSError):scanner.scan(mcp=True)
        Path('.openaudit-agentgate-root').write_text('local-static-review-v1\n')
        self.assertEqual(scanner.scan(mcp=True).blocked(),1)

if __name__=='__main__':
    with patch('socket.socket',side_effect=AssertionError('offline')):
        unittest.main()

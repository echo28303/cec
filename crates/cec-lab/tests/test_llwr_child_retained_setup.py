"""Finite metadata regressions; no controller import, Wallet, native or Store.
This suite exercises integrated retained-context readers without native execution.
"""
import ast
import copy
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import tempfile
import types
import unittest

ROOT=Path(__file__).resolve().parents[3]
SOURCE=ROOT/'scripts/cec-llwr-child-submit-loss.py'
RUST=ROOT/'crates/cec-wallet/examples/llwr_child_submit_loss.rs'
class Refused(Exception):pass
def need(value,code):
    if not value:raise Refused(code)
def private(path,directory=False):
    path=Path(path);s=path.lstat()
    need(path.is_absolute() and path.resolve(strict=True)==path and s.st_uid==os.getuid()
         and s.st_mode&0o077==0 and (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode)), 'PRIVATE')

class RetainedMetadata(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory(prefix='cec-ret-meta-')
        self.root=Path(self.temp.name);os.chmod(self.root,0o700)
        tree=ast.parse(SOURCE.read_text())
        names={'decode','retained_directory','retained_identity','retained_pin','retained_context','retained_request','retained_setup_binding'}
        selected=[node for node in tree.body if isinstance(node,ast.FunctionDef) and node.name in names]
        self.ns=dict(Path=Path,os=os,stat=stat,re=re,hashlib=hashlib,json=json,need=need,
            C=types.SimpleNamespace(HEX=re.compile(r'[0-9a-f]{64}'),private=private),
            ID_FIELDS=('original_command_id','recipient_receive_id','sender_receive_id','successor_command_id'))
        exec(compile(ast.Module(body=selected,type_ignores=[]),str(SOURCE),'exec'),self.ns)
        self.ids={name:f'{i:032x}' for i,name in enumerate(self.ns['ID_FIELDS'],1)}
        old=self.root/'old';old.mkdir(mode=0o700)
        self.contexts={}
        for role in ('s','r'):
            d=old/role;d.mkdir(mode=0o700);state=d/'client';state.mkdir(mode=0o700)
            socket=d/'sock'
            identity=dict(schema='cec-wallet-runtime-client-context-v1',owner_uid=0,
                socket_path_sha256_hex=hashlib.sha256(os.fsencode(socket)).hexdigest())
            self.contexts[role]=dict(state=str(state),socket=str(socket),identity=self.pin(state/'context.json',identity))
    def tearDown(self):self.temp.cleanup()
    def pin(self,path,value):
        b=json.dumps(value,separators=(',',':')).encode();path.write_bytes(b);os.chmod(path,0o600)
        return dict(path=str(path),sha256=hashlib.sha256(b).hexdigest())
    def request(self,role,id_field,kind='receive',amount=100):
        context=self.contexts[role];command=dict(command=kind,command_id=self.ids[id_field])
        if kind=='prepare':command.update(address='fixture-address',amount=amount)
        request=dict(schema='cec-wallet-runtime-ipc-v1',command=command)
        b=json.dumps(request,separators=(',',':')).encode()
        local=('ab' if role=='r' else ('cd' if kind=='prepare' else 'ef'))*16
        record=dict(schema='cec-wallet-runtime-client-request-v1',local_request_id=local,
            socket_path_sha256_hex=hashlib.sha256(os.fsencode(context['socket'])).hexdigest(),
            request_sha256_hex=hashlib.sha256(b).hexdigest(),request=request)
        return self.pin(Path(context['state'])/(local+'.request.json'),record)
    def test_existing_mapped_root_context_accepts_as_data_without_socket(self):
        ctx=self.contexts['s'];self.ns['retained_context'](ctx,Path(ctx['state']).parent)
        self.assertFalse(Path(ctx['socket']).exists())
    def test_missing_context_refuses_without_creating_it(self):
        ctx=self.contexts['s'];p=Path(ctx['identity']['path']);p.unlink()
        before=set(Path(ctx['state']).iterdir())
        with self.assertRaises(OSError):self.ns['retained_context'](ctx,Path(ctx['state']).parent)
        self.assertFalse(p.exists());self.assertEqual(before,set(Path(ctx['state']).iterdir()))
    def test_wrong_recorded_uid_and_foreign_socket_refuse(self):
        ctx=copy.deepcopy(self.contexts['s']);p=Path(ctx['identity']['path'])
        identity=json.loads(p.read_bytes());identity['owner_uid']=os.getuid() if os.getuid()!=0 else 1
        ctx['identity']=self.pin(p,identity)
        with self.assertRaises(Refused):self.ns['retained_context'](ctx,p.parent.parent)
        ctx=copy.deepcopy(self.contexts['r']);ctx['socket']=str(self.root/'foreign')
        with self.assertRaises(Refused):self.ns['retained_context'](ctx,Path(ctx['state']).parent)
    def test_same_receive_and_prepare_requests_validate_without_redelivery(self):
        for role,key,kind in [('s','sender_receive_id','receive'),('r','recipient_receive_id','receive'),('s','original_command_id','prepare')]:
            pin=self.request(role,key,kind)
            row=self.ns['retained_request'](self.contexts[role],pin,self.ids[key],kind)
            self.assertEqual(row['request']['command']['command_id'],self.ids[key])
    def test_foreign_id_client_kind_or_altered_canonical_hash_refuses(self):
        pin=self.request('s','original_command_id','prepare');ctx=self.contexts['s']
        for context,command_id,kind in [(self.contexts['r'],self.ids['original_command_id'],'prepare'),
            (ctx,self.ids['successor_command_id'],'prepare'),(ctx,self.ids['original_command_id'],'receive')]:
            with self.assertRaises(Refused):self.ns['retained_request'](context,pin,command_id,kind)
        p=Path(pin['path']);row=json.loads(p.read_bytes());row['request_sha256_hex']='00'*32;pin=self.pin(p,row)
        with self.assertRaises(Refused):self.ns['retained_request'](ctx,pin,self.ids['original_command_id'],'prepare')
    def test_wrong_amount_boolean_and_extra_authority_field_refuse(self):
        for amount in [99,101,True]:
            pin=self.request('s','original_command_id','prepare',amount)
            with self.assertRaises(Refused):self.ns['retained_request'](self.contexts['s'],pin,self.ids['original_command_id'],'prepare')
        pin=self.request('s','original_command_id','prepare');p=Path(pin['path']);row=json.loads(p.read_bytes())
        row['request']['command']['unlock']=True;pin=self.pin(p,row)
        with self.assertRaises(Refused):self.ns['retained_request'](self.contexts['s'],pin,self.ids['original_command_id'],'prepare')
    def test_pin_change_duplicate_json_and_overbound_refuse(self):
        pin=self.request('s','sender_receive_id');pin['sha256']='00'*32
        with self.assertRaises(Refused):self.ns['retained_pin'](pin)
        p=self.root/'duplicate';p.write_bytes(b'{"a":1,"a":2}');os.chmod(p,0o600)
        pin=dict(path=str(p),sha256=hashlib.sha256(p.read_bytes()).hexdigest())
        with self.assertRaises(Refused):self.ns['retained_pin'](pin)
        p.write_bytes(b'x'*4097);pin['sha256']=hashlib.sha256(p.read_bytes()).hexdigest()
        with self.assertRaises(Refused):self.ns['retained_pin'](pin,4096)
    def test_old_context_symlink_is_not_accepted(self):
        ctx=copy.deepcopy(self.contexts['s']);old=Path(ctx['identity']['path']);target=old.with_name('saved');old.rename(target);old.symlink_to(target)
        with self.assertRaises(Refused):self.ns['retained_context'](ctx,old.parent.parent)
    def test_retained_mode_id_namespace_and_prior_failure_contract(self):
        run=self.root/'run';output=run/'evidence/old';output.mkdir(parents=True,mode=0o700);os.chmod(run,0o700);os.chmod(output.parent,0o700)
        prior=dict(schema='cec-llwr-child-submit-loss-driver-v1',output_directory=str(output),ipc_directory=str(self.root/'old'),
            run_directory=str(run),run_id='aa'*16,run_manifest_sha256='bb'*32,original_sender_config=str(run/'wallet-configs/late.json'),
            original_recipient_config=str(run/'wallet-configs/late-recipient.json'),original_api_address='127.0.0.1:1',
            original_amount=100,successor_amount=99,**self.ids)
        setup=dict(prior_driver_plan=self.pin(output/'driver-plan.json',prior),
            prior_terminal_review=self.pin(self.root/'review',dict(status='CONFIRMED_TERMINAL_FAIL_SOURCE_FIXTURE_COUNTER_GUARD_NATIVE_REPLY_LOSS_NOT_QUALIFIED')),
            sender_client=self.contexts['s'],recipient_client=self.contexts['r'],prepare_request=self.request('s','original_command_id','prepare'),
            sender_receive_request=self.request('s','sender_receive_id'),recipient_receive_request=self.request('r','recipient_receive_id'))
        args=(run,prior['run_id'],prior['run_manifest_sha256'],run/'evidence/new',self.root/'new','127.0.0.1:1')
        self.assertEqual(self.ns['retained_setup_binding'](setup,*args),self.ids)
        for field,value in [('run_id','cc'*16),('original_amount',99),('successor_command_id',self.ids['original_command_id'])]:
            changed=dict(prior);changed[field]=value;bad=dict(setup);bad['prior_driver_plan']=self.pin(output/'driver-plan.json',changed)
            with self.assertRaises(Refused):self.ns['retained_setup_binding'](bad,*args)
    def test_structural_fresh_tail_and_epoch_one_never_import_old_client(self):
        tree=ast.parse(SOURCE.read_text());prepare=next(n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name=='prepare')
        text=ast.unparse(prepare)
        self.assertIn('original_ids if retained else',text)
        rust=RUST.read_text();branch=rust.split('let setup = if let Some(previous) = &retained {',1)[1].split('} else {',1)[0]
        self.assertNotIn('client.retain',branch);self.assertNotIn('TypedRuntimeCommand::Receive',branch);self.assertNotIn('TypedRuntimeCommand::Prepare',branch)
        self.assertIn('sender.command_status',branch);self.assertIn('CommandProgress::ProvedHeld',branch)
        epoch=rust.split('let destination = if let Some(previous) = &retained {',1)[1].split('} else {',1)[0]
        self.assertIn('receive_original_id',epoch);self.assertNotIn('load_retained_file',epoch)
        self.assertIn('migrate_legacy: epoch == 0 && retained.is_none()',rust)
        self.assertLess(rust.index('ORIGINAL_MAPPED_ROOT_NAMESPACE_REQUIRED'),rust.index('RuntimeClient::open('))
        self.assertNotIn('RuntimeClient::open(&context',rust)

    def test_exact600_files_and_single_link_are_required(self):
        ctx=self.contexts['s'];pin=ctx['identity'];p=Path(pin['path'])
        self.ns['retained_pin'](pin)
        for mode in (0o400,0o700):
            os.chmod(p,mode)
            with self.assertRaises(Refused):self.ns['retained_pin'](pin)
        os.chmod(p,0o600);os.link(p,self.root/'alias')
        with self.assertRaises(Refused):self.ns['retained_pin'](pin)
    def test_client_directory_wrong_modes_are_refused_without_creation(self):
        ctx=self.contexts['s'];state=Path(ctx['state']);identity=Path(ctx['identity']['path'])
        for mode in (0o400,0o600,0o750,0o775):
            os.chmod(state,mode)
            try:
                with self.assertRaises((Refused,OSError)):self.ns['retained_context'](ctx,state.parent)
            finally:os.chmod(state,0o700)
        self.assertTrue(identity.exists())
    def read_hook(self,hook,uid_drift=False):
        active=False
        def observed_read(fd,count):
            nonlocal active
            data=os.read(fd,count)
            if not active:
                active=True;hook()
            return data
        def observed_fstat(fd):
            info=os.fstat(fd)
            if active and uid_drift:
                fields=('st_dev','st_ino','st_uid','st_mode','st_nlink','st_size','st_mtime_ns','st_ctime_ns')
                changed={name:getattr(info,name) for name in fields};changed['st_uid']+=1
                return types.SimpleNamespace(**changed)
            return info
        fields=('open','close','getuid','fsencode','O_RDONLY','O_NOFOLLOW','O_NONBLOCK','O_CLOEXEC')
        self.ns['os']=types.SimpleNamespace(**{name:getattr(os,name) for name in fields},read=observed_read,fstat=observed_fstat)
    def test_identical_named_replacement_after_held_read_refuses(self):
        p=self.root/'record';pin=self.pin(p,dict(fixture_data_only=True));bytes_before=p.read_bytes()
        def replace():
            p.rename(self.root/'original-retained');p.write_bytes(bytes_before);os.chmod(p,0o600)
        self.read_hook(replace)
        try:
            with self.assertRaises(Refused):self.ns['retained_pin'](pin)
        finally:self.ns['os']=os
        self.assertEqual(p.read_bytes(),bytes_before)
        self.assertEqual((self.root/'original-retained').read_bytes(),bytes_before)
    def test_growth_truncation_mode_link_and_uid_drift_refuse(self):
        for drift in ('growth','truncation','mode','link','uid'):
            with self.subTest(drift=drift):
                p=self.root/('record-'+drift);pin=self.pin(p,dict(fixture_data_only=True))
                def change():
                    if drift=='growth':
                        with p.open('ab') as stream:stream.write(b'x')
                    elif drift=='truncation':p.write_bytes(b'')
                    elif drift=='mode':os.chmod(p,0o400)
                    elif drift=='link':os.link(p,p.with_name(p.name+'-alias'))
                self.read_hook(change,uid_drift=drift=='uid')
                try:
                    with self.assertRaises(Refused):self.ns['retained_pin'](pin)
                finally:self.ns['os']=os
    def test_fifo_pin_refuses_without_blocking_or_read(self):
        p=self.root/'fifo';os.mkfifo(p,0o600)
        pin=dict(path=str(p),sha256='00'*32)
        with self.assertRaises(Refused):self.ns['retained_pin'](pin)

if __name__=='__main__':unittest.main()

import base64, json, os, sys, threading, time
from p2p.config import Config
from p2p.session import Session

role = sys.argv[1]
conf_path = sys.argv[2]
conf = json.load(open(conf_path, encoding='utf-8'))
env = {}
for line in open(os.path.expanduser('~/.config/straypigeon/mail.env'), encoding='utf-8'):
    line = line.strip()
    if line and not line.startswith('#') and '=' in line:
        k, v = line.split('=', 1); env[k] = v

common = dict(
    name=role, peer=('B' if role == 'A' else 'A'), port=int(conf['port']), role=conf['role'],
    host='0.0.0.0', advertise_host=conf['advertise_host'],
    keepalive=0.0, punch_window=15.0, signal_timeout=240.0,
    log_dir=conf['log_dir'],
)
signal = conf.get('signal', 'smtp')
if signal == 'http':
    cfg = Config(**common, signal_mode='http', rendezvous_url=conf['rdv_url'],
                 rendezvous_token=conf.get('rdv_token', ''), imap_poll_interval=0.05)
else:
    cfg = Config(
        **common, signal_mode='smtp',
        imap_host=env['IMAP_HOST'], imap_user=env['EMAIL'], imap_password=env['PASSWORD'],
        smtp_host=env['SMTP_HOST'], smtp_port=465, my_email=env['EMAIL'],
        peer_email=conf['peer_email'], folder='INBOX',
    )
cfg._psk = base64.b64decode(conf['psk_b64'])
print(json.dumps({'event':'config','role':role,'advertise_host':conf['advertise_host'],'port':cfg.port,'signal':signal}),flush=True)
events=[]; connected=threading.Event(); done=threading.Event()
def sink(kind,payload):
    if kind=='state':
        rec={'t':time.time(),'state':payload.get('state'),'peer':payload.get('peer')}; events.append(rec)
        print(json.dumps({'event':'state',**rec}),flush=True)
        if payload.get('state')=='connected': connected.set()
    elif kind=='error':
        events.append({'t':time.time(),'error':payload.get('code'),'detail':payload.get('detail')})
        print(json.dumps({'event':'error',**payload}),flush=True)
sess=Session(cfg); sess.gui=True; sess.event_sink=sink
def runner():
    try: code=sess.run(); print(json.dumps({'event':'run_return','code':code}),flush=True)
    except Exception as exc: print(json.dumps({'event':'exception','type':type(exc).__name__,'detail':str(exc)[:300]}),flush=True)
    finally: done.set()
t0=time.time(); th=threading.Thread(target=runner,daemon=True); th.start()
ok=connected.wait(180); result={'ok':ok,'connect_s':time.time()-t0 if ok else None}
time.sleep(1.0); sess.stop(); th.join(10)
result.update({'role':role,'events':events,'done':done.is_set(),'elapsed_s':time.time()-t0})
print(json.dumps({'event':'result',**result}),flush=True)
if not ok: raise SystemExit(1)

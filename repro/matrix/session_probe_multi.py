import base64, json, os, sys, threading, time
from p2p.config import Config
from p2p.session import Session

role = sys.argv[1]
conf = json.load(open(sys.argv[2], encoding='utf-8'))
common = dict(
    name=role, peer=('B' if role == 'A' else 'A'), port=int(conf['port']), role=conf['role'],
    host='0.0.0.0', advertise_host=conf['advertise_host'],
    keepalive=0.0, punch_window=float(conf.get('punch_window', 15.0)),
    signal_timeout=float(conf.get('signal_timeout', 240.0)),
    log_dir=conf['log_dir'],
)
cfg = Config(
    **common, signal_mode='smtp',
    imap_host=conf['imap_host'], imap_user=conf['my_email'], imap_password=conf['imap_password'],
    smtp_host=conf['smtp_host'], smtp_port=int(conf.get('smtp_port', 465)),
    my_email=conf['my_email'], peer_email=conf['peer_email'], folder='INBOX',
    imap_poll_interval=float(conf.get('imap_poll_interval', 0.5)),
)
cfg._psk = base64.b64decode(conf['psk_b64'])
print(json.dumps({'event':'config','role':role,'peer_email':conf['peer_email'],
                  'my_email':conf['my_email'],'port':cfg.port}),flush=True)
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
deadline=time.time()+180
while time.time()<deadline and not connected.is_set() and not done.is_set():
    time.sleep(0.1)
ok=connected.is_set(); result={'ok':ok,'connect_s':time.time()-t0 if ok else None}
time.sleep(0.5); sess.stop(); th.join(5)
result.update({'role':role,'events':events,'done':done.is_set(),'elapsed_s':time.time()-t0})
print(json.dumps({'event':'result',**result}),flush=True)
if not ok: raise SystemExit(1)

#!/usr/bin/env python3
"""Run cross-operator full-stack Session rounds on A/B (LAN)."""
import argparse, base64, json, secrets, time, threading
from pathlib import Path
import paramiko

CRED = {
 "A": ("192.168.122.138", "debian4testa", "debian4testa", "/home/debian4testa/stray"),
 "B": ("192.168.122.14", "debian4testb", "debian4testb", "/home/debian4testb/stray"),
}
ACCOUNTS = json.load(open(Path(__file__).parent / "accounts.json", encoding="utf-8"))

def connect(label):
    host,user,pw,base = CRED[label]
    c=paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    c.connect(host,22,username=user,password=pw,timeout=15,allow_agent=False,look_for_keys=False)
    return c

def upload(c, local, remote):
    s=c.open_sftp()
    s.put(str(local), remote); s.chmod(remote, 0o600); s.close()

def write_json(c, obj, remote):
    s=c.open_sftp()
    with s.file(remote,"w") as f: f.write(json.dumps(obj,indent=1))
    s.chmod(remote,0o600); s.close()

def run_probe(c, label, cmd, timeout=300):
    _,so,se=c.exec_command(cmd,timeout=timeout)
    code=so.channel.recv_exit_status()
    out=so.read().decode("utf-8","replace"); err=se.read().decode("utf-8","replace")
    last={}; states=[]
    for line in out.splitlines():
        line=line.strip()
        if not line.startswith("{"): continue
        try: d=json.loads(line)
        except Exception: continue
        if d.get("event")=="result": last=d
        elif d.get("event")=="state": states.append(d)
    return {"exit":code,"result":last,"states":states,"stderr":err[-300:]}

def one_round(ca, cb, ak, bk, r, out, delay=0):
    psk=base64.b64encode(secrets.token_bytes(32)).decode()
    runid=f"fs-{ak}-{bk}-{r}-{int(time.time())}"
    a,b=ACCOUNTS[ak],ACCOUNTS[bk]
    cfgA=dict(role="initiator",port=40000,advertise_host="192.168.122.138",log_dir=f"/tmp/{runid}-A",
              signal="smtp",peer_email=b["email"],my_email=a["email"],imap_host=a["imap"],
              imap_password=a["password"],smtp_host=a["smtp"],smtp_port=465,psk_b64=psk,
              signal_timeout=240.0,imap_poll_interval=0.5)
    cfgB=dict(role="responder",port=40001,advertise_host="192.168.122.14",log_dir=f"/tmp/{runid}-B",
              signal="smtp",peer_email=a["email"],my_email=b["email"],imap_host=b["imap"],
              imap_password=b["password"],smtp_host=b["smtp"],smtp_port=465,psk_b64=psk,
              signal_timeout=240.0,imap_poll_interval=0.5)
    write_json(ca,cfgA,"/tmp/fs_A.json"); write_json(cb,cfgB,"/tmp/fs_B.json")
    baseA=CRED["A"][3]; baseB=CRED["B"][3]
    env=f"P2P_SIGNAL_SEND_DELAY={delay} " if delay else ""
    cmdA=f"cd {baseA} && {env}PYTHONPATH={baseA} .venv/bin/python /tmp/session_probe_multi.py A /tmp/fs_A.json"
    cmdB=f"cd {baseB} && PYTHONPATH={baseB} .venv/bin/python /tmp/session_probe_multi.py B /tmp/fs_B.json"
    tb=threading.Thread(target=lambda: out.__setitem__("B", run_probe(cb,"B",cmdB)))
    tb.start(); time.sleep(2.0)
    out["A"]=run_probe(ca,"A",cmdA); tb.join()
    return {"round":r,"pair":f"{ak}->{bk}","delay":delay,"A":out.get("A"),"B":out.get("B")}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument("--pairs", default="163:126,126:qq,163:qq")
    ap.add_argument("--rounds", type=int, default=50)
    ap.add_argument("--out", default="fullstack_rows.jsonl")
    ap.add_argument("--delays", default="")
    args=ap.parse_args()
    pairs=[p.split(":") for p in args.pairs.split(",") if p]
    ca=connect("A"); cb=connect("B")
    probe=Path(__file__).parent/"session_probe_multi.py"
    upload(ca,probe,"/tmp/session_probe_multi.py"); upload(cb,probe,"/tmp/session_probe_multi.py")
    rows=[]
    delays=[int(x) for x in args.delays.split(",") if x.strip()] or [0]
    try:
        for ak,bk in pairs:
            for delay in delays:
                for r in range(args.rounds):
                    rec=one_round(ca,cb,ak,bk,r,{},delay=delay)
                    rows.append(rec)
                    with open(args.out,"a",encoding="utf-8") as f: f.write(json.dumps(rec)+"\n")
                    A=rec["A"]["result"] if rec.get("A") else {}
                    B=rec["B"]["result"] if rec.get("B") else {}
                    print(f"{ak}->{bk} d={delay} r{r} A_ok={A.get('ok')} A={A.get('connect_s')} A_elapsed={A.get('elapsed_s')} B_ok={B.get('ok')} B_elapsed={B.get('elapsed_s')}", flush=True)
    finally:
        ca.close(); cb.close()

if __name__=="__main__": main()

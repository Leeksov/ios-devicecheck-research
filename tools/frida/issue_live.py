import frida, json, time, os, sys, subprocess
dev = frida.get_device_manager().add_remote_device(os.environ.get('DEV', '127.0.0.1'))
log = open('issue_live.jsonl', 'a')
def on(m, d): rec = m.get('payload', m); log.write(json.dumps(rec) + '\n'); log.flush(); print(json.dumps(rec)[:500], flush=True)
s1 = dev.attach('mobileactivationd'); a = s1.create_script(open('agent_mad.bundle.js').read()); a.on('message', on); a.load()
s2 = dev.attach('devicecheckd'); b = s2.create_script(open('agent_issue.bundle.js').read()); b.on('message', on); b.load()
subprocess.run(['python3', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'trigger.py'), sys.argv[1], 'token', '40'], env=os.environ)
time.sleep(5)

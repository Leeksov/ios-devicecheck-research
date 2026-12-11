import os
import frida, sys, json, time
dev = frida.get_device_manager().add_remote_device(__import__('os').environ.get('DEV','127.0.0.1'))
out = open(sys.argv[2] if len(sys.argv) > 2 else 'capture.jsonl', 'a')
s = dev.attach('devicecheckd')
sc = s.create_script(open(__file__.replace('capture_token.py', 'agent_daemon.bundle.js')).read())
def on(m, d):
    rec = m.get('payload', m); out.write(json.dumps(rec) + '\n'); out.flush()
    print(json.dumps(rec)[:300], flush=True)
sc.on('message', on); sc.load()
while True: time.sleep(1)

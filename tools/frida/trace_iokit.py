# usage: trace_iokit.py <process> <outfile> <seconds>
import frida, json, time, os, sys
dev = frida.get_device_manager().add_remote_device(os.environ.get('DEV', '127.0.0.1'))
out = open(sys.argv[2], 'w')
def on(m, d): rec = m.get('payload', m); out.write(json.dumps(rec) + '\n'); out.flush()
s = dev.attach(sys.argv[1]); sc = s.create_script(open('agent_iokit.bundle.js').read()); sc.on('message', on); sc.load()
time.sleep(int(sys.argv[3]))

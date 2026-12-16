'use strict';
// Private ordinary-file/process fixture. No sockets, child_process or upload.
const fs = require('fs');
const path = require('path');
const config = JSON.parse(fs.readFileSync(process.argv[4], 'utf8'));
const root = config.root;
function record(name, data) {
  fs.writeFileSync(path.join(root, name + '.json'), JSON.stringify(data));
}
if (config.mode === 'ignore-term') {
  process.on('SIGTERM', () => record('term-ignored', {pid:process.pid}));
}
const stat = fs.readFileSync('/proc/self/stat', 'utf8');
record('started', {pid:process.pid, start_ticks:stat.slice(stat.lastIndexOf(')')+2).split(' ')[19], mode:config.mode});
if (config.mode === 'hostkey') {
  process.stderr.write('DCENT SSH HOST KEY CHANGED\n', () => process.exit(1));
} else if (config.mode === 'success') {
  process.stdout.write('fixture-only ordinary output\n', () => process.exit(0));
} else if (config.mode === 'flood' || config.mode === 'race' || config.mode === 'ignore-term') {
  const chunk = Buffer.alloc(32768, 0x61);
  const total = 4 * 1024 * 1024;
  // A true write() return only describes queue pressure. The actual callback
  // AND any required drain must complete before the next chunk/ready marker.
  function writeChunk(stream, bytes) {
    return new Promise((resolve, reject) => {
      let returned = false;
      let callbackDone = false;
      let needsDrain = false;
      let drainDone = false;
      function finish() {
        if (returned && callbackDone && (!needsDrain || drainDone)) {
          resolve(bytes.length);
        }
      }
      function onDrain() { drainDone = true; finish(); }
      stream.once('drain', onDrain);
      try {
        const ready = stream.write(bytes, (error) => {
          if (error) {
            stream.removeListener('drain', onDrain);
            reject(error);
            return;
          }
          callbackDone = true;
          finish();
        });
        needsDrain = !ready;
        returned = true;
        if (!needsDrain) {
          stream.removeListener('drain', onDrain);
          drainDone = true;
        }
        finish();
      } catch (error) {
        stream.removeListener('drain', onDrain);
        reject(error);
      }
    });
  }
  async function flood(stream) {
    let callbackBytes = 0;
    while (callbackBytes < total) {
      callbackBytes += await writeChunk(stream, chunk);
    }
    if (callbackBytes !== total || stream.writableLength !== 0) {
      throw new Error('fixture producer still has uncompleted bytes');
    }
    return {callback_bytes:callbackBytes, writable_length:stream.writableLength};
  }
  (async () => {
    const stdout = await flood(process.stdout);
    const stderr = await flood(process.stderr);
    record('flood-complete', {
      stdout_bytes:stdout.callback_bytes, stderr_bytes:stderr.callback_bytes,
      stdout_callback_completed_bytes:stdout.callback_bytes,
      stderr_callback_completed_bytes:stderr.callback_bytes,
      stdout_writable_length:stdout.writable_length,
      stderr_writable_length:stderr.writable_length,
      actual_write_callbacks_and_required_drains_completed:true
    });
    const timer = setInterval(() => {
      if (config.mode === 'race' && fs.existsSync(path.join(root, 'exit-now'))) {
        clearInterval(timer);
        process.exit(0);
      }
    }, 5);
  })().catch((error) => {
    record('flood-error', {message:String(error), stack:error.stack || null});
    process.stderr.write('fixture flood error: ' + String(error) + '\n', () => process.exit(2));
  });
} else {
  record('invalid', {mode:config.mode});
  process.exit(2);
}

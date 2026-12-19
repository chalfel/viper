export function measure(name, work) {
  let batch = 1, done = 0, sink = 0;
  const start = process.hrtime.bigint();
  for (;;) {
    for (let i = 0; i < batch; i++) sink = (sink + work(done + i)) % 1000003;
    done += batch;
    const nanos = Number(process.hrtime.bigint() - start);
    if (nanos >= 1e9) { console.log(name, Math.floor(done * 1e9 / nanos), sink % 7); return; }
    if (nanos < 5e6) batch *= 2;
  }
}
export async function measureAsync(name, work) {
  let done = 0, sink = 0;
  const start = process.hrtime.bigint();
  for (;;) {
    sink = (sink + await work(done)) % 1000003;
    done += 1;
    if (done % 16 === 0) {
      const nanos = Number(process.hrtime.bigint() - start);
      if (nanos >= 1e9) { console.log(name, Math.floor(done * 1e9 / nanos), sink % 7); return; }
    }
  }
}

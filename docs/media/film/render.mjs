// Renders the film in small pieces, for a machine with very little free disk.
//
//   node render.mjs            (run inside this folder; safe to run again: finished pieces are kept)
//   OUT=/path/on/a/big/disk/renders node render.mjs    pieces and the result go there instead of ./renders
//
// With 2 GB or more of free disk, `npx hyperframes render` does the same job faster.
//
// `hyperframes render` first extracts every frame of the source recording to disk (a few hundred MB for this take).
// This asks HyperFrames for the film's frames a second and a half at a time (`hyperframes snapshot --at ...`),
// encodes each batch to a short H.264 piece, deletes the stills, and joins the pieces at the end.
// The film's length is read from index.html (the root's data-duration), so the two cannot disagree.
import { spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statfsSync, writeFileSync } from 'node:fs';

const FPS = 30;
const DURATION = Number(/data-composition-id="main"[^>]*data-duration="([\d.]+)"/.exec(readFileSync('index.html', 'utf8'))?.[1]);
if (!(DURATION > 0)) {
  console.error('could not read the root data-duration from index.html');
  process.exit(1);
}
const FRAMES = Math.round(DURATION * FPS);
const BATCH = 45;
const NEED_MB = Number(process.env.NEED_MB ?? 140); // a batch briefly needs about 100 MB
const OUT = (process.env.OUT ?? 'renders').replace(/[\\/]+$/, '');
const freeMb = () => {
  const s = statfsSync(OUT);
  return Math.floor((Number(s.bavail) * Number(s.bsize)) / 1048576);
};
const run = (cmd, args) => {
  const r = spawnSync(cmd, args, { shell: true, encoding: 'utf8' });
  if (r.status !== 0) {
    console.error(`${cmd} failed:\n${(r.stderr || r.stdout || '').slice(-1500)}`);
    process.exit(1);
  }
  return r.stdout;
};

mkdirSync(OUT, { recursive: true });
console.log(`${DURATION} s, ${FRAMES} frames, into ${OUT}`);
const parts = [];
for (let first = 0, n = 0; first < FRAMES; first += BATCH, n++) {
  const part = `${OUT}/part-${String(n).padStart(2, '0')}.mp4`;
  parts.push(part);
  if (existsSync(part)) continue;
  if (freeMb() < NEED_MB) {
    console.error(`stopped before piece ${n}: ${freeMb()} MB free, ${NEED_MB} MB needed. Free some space and run again.`);
    process.exit(2);
  }
  const count = Math.min(BATCH, FRAMES - first);
  const times = Array.from({ length: count }, (_, i) => ((first + i) / FPS).toFixed(4).replace(/\.?0+$/, '') || '0');
  const dir = `${OUT}/stills`;
  rmSync(dir, { recursive: true, force: true });
  const started = Date.now();
  run('hyperframes', ['snapshot', '--at', times.join(','), '--no-end', '-o', dir]);
  const stills = readdirSync(dir)
    .filter((f) => /^frame-\d+-at-.*\.png$/.test(f))
    .sort((a, b) => Number(a.match(/^frame-(\d+)/)[1]) - Number(b.match(/^frame-(\d+)/)[1]));
  if (stills.length !== count) {
    console.error(`piece ${n}: expected ${count} stills, got ${stills.length}`);
    process.exit(1);
  }
  writeFileSync(`${dir}/list.txt`, stills.map((f) => `file '${f}'\nduration ${1 / FPS}`).join('\n') + '\n');
  run('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', `${dir}/list.txt`, '-vf', `fps=${FPS},format=yuv420p`,
    // -frames:v: without it ffmpeg repeats the last still of a batch once.
    '-frames:v', String(count), '-c:v', 'libx264', '-preset', 'slow', '-crf', '18', '-g', String(FPS), `${part}.tmp.mp4`]);
  run('node', ['-e', `"require('fs').renameSync('${part}.tmp.mp4','${part}')"`]);
  rmSync(dir, { recursive: true, force: true });
  console.log(`piece ${n} (frames ${first}-${first + count - 1}) in ${((Date.now() - started) / 1000).toFixed(0)} s, ${freeMb()} MB free`);
}

writeFileSync(`${OUT}/parts.txt`, parts.map((p) => `file '${p.replace(`${OUT}/`, '')}'`).join('\n') + '\n');
run('ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0', '-i', `${OUT}/parts.txt`, '-c', 'copy', '-movflags', '+faststart', `${OUT}/cordon-demo.mp4`]);
console.log(`done: ${OUT}/cordon-demo.mp4`);

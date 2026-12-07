# The README film

The source of `docs/media/cordon-demo.mp4` and `cordon-demo.gif`: a film of one real session of Cordon
in `-dry-run`. It is a [HyperFrames](https://www.npmjs.com/package/hyperframes) project: HTML scenes
rendered to video. The brief is `SPEC.md`; `STORYLINES.md` keeps the two storylines not built.

## What is real

Everything that looks like the product is the product. `record.mjs` builds Cordon's interface into
`cordon.exe`, starts it with `-dry-run -headless` and a fresh data folder, and sets up the Lab network
through the same API call the **New network** button makes. Four clients (kali-vm, win11-lab,
raspberrypi, ubuntu-srv) join with real DHCP exchanges against Cordon's DHCP server. Headless Chrome
then shows the interface, and the person's clicks and typing (Network out, Open uplink, the Web out
switch, Save & apply, Traffic, the packet filter, a packet, Connection) are real mouse and keyboard
input sent through the DevTools protocol. The page is a 1440 x 900 window, captured at 2880 x 1800.

What `-dry-run` changes, and the film shows it on screen ("Dry-run mode", "Simulated traffic",
"Packet engine simulated"):

- no system changes are made; DHCP and DNS listen on 127.0.0.1 test ports;
- the traffic is made up by Cordon's simulator (`internal/traffic/sources.go`), including the HTTP
  exchanges with gzip JSON bodies that the inspector rebuilds;
- the packet engine is replaced by the same rule engine (`internal/fw`) judging that simulated traffic,
  so the verdicts, hit counters and drops are what the rules really decide.

Two things are added on top of the recording:

- the person's pointer, drawn at the positions and click times the recorder logged (headless Chrome
  has no pointer to capture);
- the lines in the band above the page.

The recording runs the page twice slower than real time and is written twice faster, because this
capture manages only a few frames a second at that size. Timers, clocks and animations in the page are
slowed together. Cordon itself is not slowed, so its traffic, rates and counters in the film move
twice as fast as they would on screen. There is no cut inside the take.

## Files

| File | What it is |
| --- | --- |
| `record.mjs` | Records the take to `assets/take.mp4` and its log to `assets/take.json`; `--probe` saves stills of each moment to `qa/` instead |
| `index.html` | The film: mounts the three scenes below |
| `compositions/stage.html` | The recording, its camera, and the person's pointer |
| `compositions/lines.html` | The lines in the band |
| `compositions/end.html` | The end card |
| `render.mjs` | Renders in small pieces, for a machine short on disk |
| `SPEC.md`, `STORYLINES.md` | The brief this cut was built from, and the storylines not built |
| `REVIEW.md` | What was checked, the calls made, and the weakest shot |

The take itself is not in the repository (`assets/` is ignored). Record a new one to render again.

## Make it again

```powershell
go build -trimpath -ldflags "-s -w -H windowsgui" -o cordon.exe .
node docs/media/film/record.mjs
cd docs/media/film
npx hyperframes check
npx hyperframes render -o renders/master.mp4      # or: node render.mjs
```

Nothing else may hold `127.0.0.1:6767` or `127.0.0.1:5454` (another Cordon in `-dry-run`), or the
take's DHCP and DNS cannot start. `--port` moves the interface off 7911.

A new take has its own timings. After recording, read `assets/take.json` and update, to match it:

- the camera moves and the pointer path in `compositions/stage.html` (the events give the clicks and
  the boxes of what was clicked);
- the line times in `compositions/lines.html`, the end card's start in `index.html` and the root's
  `data-duration` (which `render.mjs` reads).

The video in the README is the render encoded to stay small, and the GIF is cut from the render at the
800 px the README shows it at:

```powershell
ffmpeg -i renders/master.mp4 -an -c:v libx264 -preset slow -crf 26 -pix_fmt yuv420p -movflags +faststart ../cordon-demo.mp4
ffmpeg -i renders/master.mp4 -vf "fps=10,scale=800:-1:flags=lanczos,split[a][b];[a]palettegen=max_colors=64:stats_mode=diff[p];[b][p]paletteuse=dither=none:diff_mode=rectangle" ../cordon-demo.gif
```

## The stills

The screenshots in `docs/screenshots/` come from a probe run of the same session:

```powershell
node docs/media/film/record.mjs --probe --slow 1
```

It saves `qa/probe-*.png` (2880 x 1800): the overview, the uplink confirmation, the overview with the
uplink open, the firewall, the traffic page, the filtered packets, the packet inspector and the
connection view. Each screenshot is one of them at 1440 x 900
(`ffmpeg -i probe-x.png -vf scale=1440:900:flags=lanczos x.png`).

## Notes on this cut

- Silent on purpose: the README shows it as a GIF, and the video player starts muted.
- The overview, rules and packets are all shown at a scale where their text reads in the GIF at 800 px.

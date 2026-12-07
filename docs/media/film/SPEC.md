# Spec: "Closed, then opened on purpose"

The README film. The storyline is the first of `STORYLINES.md`. The times are those of the take in
`assets/take.json` (1440 x 900 at 2x); a new take moves them (README, "Make it again").

```text
GOAL:    The viewer believes a lab network behind Cordon is closed until they open it, sees that opening it is
         one rule they can watch working down to a single packet, and wants to try it.
OUTPUT:  HyperFrames, 1920 x 1080, 30 fps
TIME:    the take's length plus the 4.7 s end card, x 30 frames. No music: no BPM.
LOOK:    Ground: flat #34d399 (Cordon's accent, the colour of "allowed" and of the mark), no texture, no gradient.
         Ink: #04130d on the ground. The product UI is dark (#0a0e13) and sits on the ground as a window.
         Display: Inter 900, 64 px, tracking -3%, one line, left edge at x = 106, in a 120 px band above the page.
         End card: name 158 px, claim 72 px, address JetBrains Mono 36 px.
         Medium: product UI. The page is one real recording (record.mjs, 2880 x 1800), shown through a pane whose
         shape changes: a window on the ground (22 px corners) or the full frame under the band.
         Shadow under the pane: 0 22 px 44 px at 30% of #04130d. No grain, no vignette.
OBJECTS: The overview with its map: N clients, This PC, Outside unreachable (real). The Network out switch and the
         "Open the uplink?" confirmation (real). The Firewall rules table with the Web out switch and live hit
         counters, and the Save & apply bar (real). The Traffic page with rates, dropped packets and the chart (real).
         The packet filter, the Pause button and the packet rows (real). The inspector's Packet tab (layers, bytes)
         and Connection tab (HTTP messages, JSON tree) (real).
         The person's pointer: a dark arrow with a white edge, drawn over the recording at the logged positions.
MOTION:  Camera: power3.inOut, 0.65 s (20 frames), one move per beat, holds while the UI acts.
         Lines: rise 105% from behind a mask, power3.out, 12 frames; leave upward, power2.in, 6 frames; still while read.
         Pointer: power2.inOut along the logged path; click = 0.82 scale for 2 frames and one ring, 13 frames.
         End card: the mark scales in back.out(1.7) 13 frames, its shield is drawn 15 frames, the nodes pop
         back.out(2) 9 frames with a 2-frame stagger; the name slides out power3.out 15 frames.
         Speed: the take plays at 1x. Its page ran 2x slower than real time; Cordon's traffic did not.
SHOTS:   1 overview, wide then the map: "Four lab machines. Nothing gets out."
         2 Network out clicked, the confirmation close: "Opening it is a decision."
         3 the rules table close, Web out switched on, Save & apply: "One rule lets the web out."
         4 the Traffic page, rates and drops: "Watch what passes, and what is dropped."
         5 the packets, filtered for json, paused, one clicked: "Find a packet. Open it."
         6 the inspector's layers and bytes: "Every layer, linked to its bytes."
         7 the connection: HTTP rebuilt, the JSON body as a tree: "HTTP rebuilt. JSON as a tree."
         8 end card: the mark, "Cordon", "Nothing gets out unless you allow it", github.com/TikoTikTok/cordon.
BANNED:  the default list of the HyperFrames spec; a dark void as the ground (the UI is dark, so the ground is not);
         glow on the green; mock UI of any kind: every screen is the recording; text over the page while it is read;
         numbers sped up or edited: the counters are what the take shows.
QA:      a still at every shot's middle and at every camera move's middle: the line reads, the thing it names is in
         frame and readable, the pointer sits on what it clicks.
```

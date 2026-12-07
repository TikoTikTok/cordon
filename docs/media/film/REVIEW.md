# Review

## Creative calls

- Storyline 1 of `STORYLINES.md` ("Closed, then opened on purpose"): it shows the claim in the order a person
  meets it. Storylines 2 (inspector first) and 3 (a misbehaving device) were not built; why is written there.
- The ground is Cordon's green, flat: the product UI is dark, so a dark ground would be the banned void, and
  the green is the colour Cordon uses for "allowed" and for its mark.
- One uncut take at 1x. The page ran 2x slower than real time while it was recorded (for a smooth 30 fps at
  2880 x 1800); Cordon's own traffic did not, so its rates and counters move twice as fast as on screen.
- Silent, like the Reins film: the README shows it as a GIF and the player starts muted.

## What was measured and what was looked at

- `npx hyperframes check`: no errors. One warning kept on purpose: `timeline_track_too_dense` (seven lines on
  one track in `lines.html`; one line per beat is the point of that scene).
- Stills at the middle of every shot, before and after the framing fixes (`qa/review`, `qa/review2`, not kept
  in the repository). Fixed after the first pass: the overview and rules framings cut "Stop network" and the
  Outside card on the right (now 0.8 scale over CSS x 230-1430); the inspector's header was cut at the top;
  the JSON tree was small, so the film now ends on a push to the 200 OK and its tree.
- Every still and every screenshot was checked for anything of the machine it was recorded on: the Traffic
  page watches "This network: Lab network", and the only adapter named is the VMnet the lab is bound to.

## Weakest shot

The Traffic page's top (16.6-20.5 s): the chart has only the last few seconds of history, because the
take starts its network 25 s before recording. A longer warm-up (`--warm 120`) would fill more of it.

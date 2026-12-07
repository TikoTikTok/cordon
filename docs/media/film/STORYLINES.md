# Storylines

Three films that could open the README. The first one is built (`SPEC.md`).

## 1. Closed, then opened on purpose (built)

One real session, start to end, in dry-run. Four lab machines are on the network and nothing gets out:
the overview says Isolated and the outside is unreachable. The person turns on Network out, and Cordon
asks before it opens anything. On the Firewall page the person turns on one rule, "Web out", and saves.
On the Traffic page the traffic is live: what the rule allows, and the drops it doesn't allow. The person
types `json` into the packet filter, clicks a packet and opens its connection: the HTTP exchange rebuilt,
the JSON body as a tree.

Why this one: it shows the claim in the order a person meets it. Closed by default, opened on purpose
by one rule, and then you can see exactly what goes through. Every click is a real click in the real UI.

## 2. The inspector first

Open on one packet, close up: its layers, its bytes. Pull back to the connection, the HTTP messages and
the JSON tree, then further back to the Traffic page and the network around it. It ends on the overview's
"Isolated".

Not built: it sells the inspector, but the viewer only learns at the end what Cordon is for.

## 3. A device that should not talk

A new device joins over DHCP, gets a lease, and starts calling out to an unknown address on 4444. The
drop shows up in the firewall log; the person blocks the device on the Access control page and its
traffic stops.

Not built: it needs a device that misbehaves on cue. The dry-run simulator would have to be scripted for
the film, and the film would no longer be the product as it runs.

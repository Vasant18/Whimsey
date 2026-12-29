"""Whimsey's architecture diagrams.

Run with the product diagram kit (specdiagram.py) on PYTHONPATH:
    python3 whimsey_spec.py [outdir]
"""
import os
import sys

from specdiagram import Diagram, Pt

OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.dirname(os.path.abspath(__file__))


def chain(d, boxes, reverse=False):
    for a, b in zip(boxes, boxes[1:]):
        if reverse:
            d.arrow(a.left(), b.right())
        else:
            d.arrow(a.right(), b.left())


def where():
    d = Diagram(1700, 720)
    A = d.frame("agent", 40, 90, 340, 270, "Agent host", "blue")
    W = d.frame("broker", 620, 90, 440, 270, "Broker host", "orange")
    P = d.frame("saas", 1340, 90, 320, 520, "Company SaaS accounts", "red")
    S = d.frame("shield", 40, 480, 1020, 180, "AgentShield host", "green")

    agent = d.box("AI agent", 70, 150, 280, 90,
                  ["holds its own signing key", "holds no provider credential"], parent=A)
    broker = d.box("Whimsey", 650, 150, 380, 90,
                   ["checks, renders the effect, records,", "makes the call, filters the answer"],
                   accent="orange", parent=W)
    data = d.box("Data directory", 650, 280, 380, None,
                 ["sealed vault, hash chain, held calls"], parent=W)
    d.arrow(broker.bottom(), data.top(), both=True)

    providers = [("GitHub", ["issues, pull requests, files"]), ("Slack", ["allowed channels"]),
                 ("Gmail and Calendar", ["one user's mail and events"]), ("Other REST APIs", ["listed operations only"])]
    for i, (t, ls) in enumerate(providers):
        d.box(t, 1370, 150 + i * 115, 260, 76, ls, parent=P)

    veil = d.box("AgentShield", 70, 540, 960, 84,
                 ["agents and short-lived tokens, policy, approvals, decision log"], accent="green", parent=S)

    y = broker.y + broker.h / 2
    d.arrow(agent.right(), broker.left(), "tool call + token")
    d.arrow(broker.right(), Pt(P.x, y, "left"), "call with credential")
    d.arrow(agent.bottom(), veil.top((agent.x + agent.w / 2 - veil.x) / veil.w), "sign in")
    d.arrow(Pt(820, W.y + W.h, "bottom"), veil.top((820 - veil.x) / veil.w), "may this exact call happen?")
    person = d.box("Approver", 1120, 540, 180, 84, ["a person", "reads and answers"])
    d.arrow(person.left(), veil.right(), None)
    return d


def call():
    d = Diagram(1600, 610)
    H = d.frame("before", 40, 90, 1200, 170, "Hostile input, no provider secret in reach", "blue")
    s1 = [
        ("Authenticate", ["pinned issuer key,", "audience, expiry"]),
        ("Parse", ["strict JSON and", "argument schema"]),
        ("Bound and render", ["connection bounds,", "the full effect"]),
        ("Decide", ["AgentShield says", "allow, ask or deny"]),
        ("Record intent", ["on the chain,", "synced to disk"]),
    ]
    r1 = [d.box(t, 70 + i * 236, 135, 190, 90, ls, parent=H) for i, (t, ls) in enumerate(s1)]
    chain(d, r1)

    A = d.frame("after", 40, 340, 1200, 170, "Provider side: the answer is hostile too", "red")
    s2 = [
        ("Mint and send", ["the only use of", "a secret"], "red"),
        ("Read the answer", ["size and time", "limits"], None),
        ("Filter", ["listed fields, secret", "scan, markers"], None),
        ("Record result", ["chain, and taint", "for the agent"], None),
        ("Return", ["result to the", "agent"], "green"),
    ]
    r2 = [d.box(t, 1014 - i * 236, 385, 190, 90, ls, accent=a, parent=A) for i, (t, ls, a) in enumerate(s2)]
    chain(d, r2, reverse=True)
    d.arrow(r1[-1].bottom(), r2[0].top(), "allowed")
    d.note(1280, 135, 280, "A refusal stops here",
           ["any doubt before the send", "means nothing is sent:", "no token, bad argument,",
            "out of bounds, deny, ask,", "control plane unreachable,", "record not writable"])
    return d


def packages():
    d = Diagram(1560, 1100)

    def layer(name, y, tag, color, specs, x=40, w=1040, accent=None):
        f = d.frame(name, x, y, w, 120, tag, color)
        n = len(specs)
        gap = 20
        bw = (w - 40 - gap * (n - 1)) / n
        return f, [d.box(t, x + 20 + i * (bw + gap), y + 36, bw, 70, ls, accent=accent, parent=f)
                   for i, (t, ls) in enumerate(specs)]

    cmd, _ = layer("cmd", 90, "cmd", "gray", [("whimsey", ["flags and CLI"]), ("fakesaas", ["fake providers"]),
                                             ("whimsey-attack", ["attack suite"])])
    edge, _ = layer("edge", 260, "edge", "blue", [("server", ["HTTP API, MCP"]), ("admin", ["unix socket"]),
                                                  ("signin", ["loopback redirect"]),
                                                  ("config", ["files"])])
    flow, _ = layer("flow", 430, "flow", "orange", [("broker", ["pipeline, held calls, taint, limits"])])
    net, _ = layer("net", 600, "net: may dial", "red",
                   [("egress", ["dialer"]), ("mint", ["tokens"]), ("shield", ["client"])], w=470)
    state, _ = layer("state", 600, "state: may write", "teal",
                     [("vault", ["secrets"]), ("chain", ["records"]), ("held", ["calls"]), ("statefs", ["files"])],
                     x=610, w=470)
    core, _ = layer("core", 770, "core: pure", "green",
                    [("connector", ["types"]), ("github ...", ["providers"]), ("respond", ["filter"]),
                     ("token", ["verify"]), ("schema", ["arguments"])])
    base, _ = layer("base", 940, "base", "gray",
                    [("model", ["types"]), ("strictjson", ["canonical"]), ("safeout", ["sanitise"]), ("clock", ["time"])])

    def down(a, b, x):
        d.arrow(Pt(x, a.y + a.h, "bottom"), Pt(x, b.y, "top"))

    down(cmd, edge, 560)
    down(edge, flow, 560)
    down(flow, net, 275)
    down(flow, state, 845)
    down(net, core, 275)
    down(state, core, 845)
    down(core, base, 560)
    d.arrow(Pt(net.x + net.w, 670, "right"), Pt(state.x, 670, "left"))
    d.panel(1130, 90, 390, "Rules, enforced by a test",
            ["Imports point one way down",
             "Only mint and egress reach across, to the vault",
             "Core imports no network, file or process package",
             "Only vault, mint and egress can name a secret",
             "Only egress and shield dial out",
             "Nothing runs a process",
             "Dependencies are the listed few"], accent="orange")
    return d


def approval():
    d = Diagram(1600, 760)
    F = d.frame("first", 40, 90, 1520, 170, "First call: nothing runs", "blue")
    s1 = [
        ("Agent calls", ["tool and arguments"]),
        ("Effect rendered", ["every recipient,", "target and text"]),
        ("AgentShield: ask", ["approval bound to", "the effect's hash"]),
        ("Held", ["sealed on disk,", "expires"]),
        ("Pending", ["the agent gets", "a call ID"]),
    ]
    r1 = [d.box(t, 70 + i * 300, 135, 260, 90, ls, parent=F) for i, (t, ls) in enumerate(s1)]
    chain(d, r1)

    P = d.frame("person", 40, 330, 1520, 140, "A person", "green")
    who = d.box("Approver reads the whole effect and answers", 970, 372, 500, 76,
                ["with veilctl; Whimsey has no way to approve"], accent="green", parent=P)

    R = d.frame("resume", 40, 540, 1520, 170, "Resume: runs once", "orange")
    s2 = [
        ("Agent resumes", ["same agent only"]),
        ("Check again", ["not expired, unchanged,", "still in bounds"]),
        ("Authorize again", ["spends the approval,", "checks token and roles"]),
        ("Mark executing", ["on disk before", "the send"]),
        ("Send", ["a crash now means", "unknown, never again"]),
    ]
    r2 = [d.box(t, 70 + i * 300, 585, 260, 90, ls, parent=R) for i, (t, ls) in enumerate(s2)]
    chain(d, r2)

    d.arrow(r1[3].bottom(), who.top((r1[3].x + r1[3].w / 2 - who.x) / who.w), "waits")
    d.arrow(who.left(), r2[0].top(), "approved", via=((r2[0].x + r2[0].w / 2, who.y + who.h / 2),))
    return d


def keys():
    d = Diagram(1500, 700)
    O = d.frame("outside", 40, 90, 360, 540, "Kept outside the data directory", "orange")
    D = d.frame("data", 520, 90, 640, 330, "Data directory", "blue")
    E = d.frame("export", 520, 460, 640, 170, "Break-glass export file", "red")

    kek = d.box("External key", 70, 150, 300, 230,
                ["one of:", "a passphrase", "shares held by several people", "a key file from the service manager",
                 "", "never written to the data directory"], accent="orange", parent=O)
    priv = d.box("Recipient private key", 70, 500, 300, 90, ["made and kept offline"], parent=O)

    def pair(y, a, al, b, bl, parent, verb):
        x = d.box(a, 560, y, 250, 88, al, parent=parent)
        z = d.box(b, 920, y, 200, 88, bl, parent=parent)
        d.arrow(x.right(), z.left(), verb)
        return x

    one = pair(150, "Data key per entry", ["AES-256-GCM, bound to the", "entry and its destination"],
               "Secret", ["provider key or", "refresh token"], D, "seals")
    two = pair(290, "Data key per held call", ["bound to the agent", "and the approval"],
               "Held effect", ["what was asked"], D, "seals")
    three = pair(510, "Export data key", ["wrapped to the recipient", "(X-Wing, from KRYPT)"],
                 "All entries", ["encrypted stream"], E, "seals")

    for box in (one, two):
        y = box.y + box.h / 2
        d.arrow(Pt(kek.x + kek.w, y, "right"), box.left(), "wraps")
    d.arrow(Pt(priv.x + priv.w, three.y + three.h / 2, "right"), three.left(), "opens")
    return d


def deploy():
    d = Diagram(1600, 760)
    A = d.frame("agent", 40, 90, 300, 160, "Agent host", "blue")
    H = d.frame("broker", 520, 90, 620, 440, "Broker host: systemd or one container", "orange")
    P = d.frame("saas", 1320, 90, 240, 160, "Providers", "red")
    S = d.frame("shield", 40, 370, 300, 160, "AgentShield host", "green")
    O = d.frame("off", 520, 610, 620, 140, "Kept off the broker host", "gray", dashed=True)

    agent = d.box("Agent", 70, 135, 240, 90, ["its own signing key only"], parent=A)
    serve = d.box("whimsey serve", 560, 135, 540, 90,
                  ["HTTPS for agents, such as port 18100", "a unix socket for the operator, never on the network"],
                  accent="orange", parent=H)
    etc = d.box("/etc/whimsey", 560, 280, 250, 90, ["whimsey.toml, connections,", "TLS key, plane token"], parent=H)
    data = d.box("/var/lib/whimsey", 850, 280, 250, 90, ["sealed vault, record chain,", "held calls"], parent=H)
    cli = d.box("Operator: whimsey commands", 560, 420, 540, 76,
                ["unseal, status, cred add, calls, log verify"], parent=H)
    prov = d.box("SaaS APIs", 1345, 135, 190, 90, ["GitHub, Slack,", "Google, REST"], parent=P)
    shield = d.box("veilcp", 70, 415, 240, 90, ["policy, tokens, approvals,", "decision log"], parent=S)
    keep = d.box("Key and checkpoint", 730, 640, 200, None, ["passphrase or shares,", "public checkpoint key"], parent=O)
    back = d.box("Backups", 950, 640, 170, None, ["a copy of the data", "directory, sealed"], parent=O)

    y = serve.y + serve.h / 2
    d.arrow(agent.right(), Pt(serve.x, y, "left"), "HTTPS")
    d.arrow(Pt(serve.x + serve.w, y, "right"), prov.left(), "HTTPS out")
    d.arrow(Pt(serve.x, 200, "left"), shield.top(), "asks", via=((430, 200), (430, 340), (190, 340)))
    d.arrow(etc.top(), Pt(etc.x + etc.w / 2, serve.y + serve.h, "bottom"), "read")
    d.arrow(data.top(), Pt(data.x + data.w / 2, serve.y + serve.h, "bottom"), both=True)
    d.arrow(keep.top(), Pt(keep.x + keep.w / 2, cli.y + cli.h, "bottom"), "unseal")
    d.arrow(Pt(data.x + data.w, data.y + data.h / 2, "right"), back.right(), "copy",
            via=((1180, data.y + data.h / 2), (1180, back.y + back.h / 2)), dashed=True)
    d.note(1200, 320, 360, "Root on this host",
           ["can read memory or a key file.", "Keep the agent somewhere else."])
    return d


for name, make in [("where", where), ("call", call), ("packages", packages),
                   ("approval", approval), ("keys", keys), ("deploy", deploy)]:
    try:
        make().save(os.path.join(OUT, "whimsey-" + name))
        print("ok", name)
    except Exception as exc:
        print("FAILED", name, exc)

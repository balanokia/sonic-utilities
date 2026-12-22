#
# 'topovalid' group ("show topovalid ...")
#
# Read-only view of what the topovalid container publishes to STATE_DB
# (TOPOVALID_NODE, TOPOLOGY_VALIDATION_TABLE, TOPOVALID_INTENT_STATE,
# TOPOVALID_MITIGATION), to COUNTERS_DB (TOPOVALID_COUNTERS:node) and of the operator
# intent in CONFIG_DB
# (TOPOLOGY_INTENT, TOPOLOGY_PROFILE, TOPOLOGY_INTENT_META, TOPOVALID_CONFIG).
# Nothing here writes to any database; "mitigation" rows are
# leased records, "override" shows who owns a port's admin state, and "suggest"
# only prints commands.
#

import shlex

import click
import utilities_common.cli as clicommon
from natsort import natsorted
from tabulate import tabulate

STATE_NODE_TABLE = "TOPOVALID_NODE"
STATE_NODE_KEY = "summary"
STATE_PORT_TABLE = "TOPOLOGY_VALIDATION_TABLE"
STATE_INTENT_TABLE = "TOPOVALID_INTENT_STATE"
STATE_MITIGATION_TABLE = "TOPOVALID_MITIGATION"
COUNTERS_NODE_TABLE = "TOPOVALID_COUNTERS"      # COUNTERS_DB, key "node" (v9)
COUNTERS_NODE_KEY = "node"
CONFIG_INTENT_TABLE = "TOPOLOGY_INTENT"
CONFIG_PROFILE_TABLE = "TOPOLOGY_PROFILE"
CONFIG_META_TABLE = "TOPOLOGY_INTENT_META"
CONFIG_GLOBAL_TABLE = "TOPOVALID_CONFIG"

HDR_SUMMARY = ["Interface", "Status", "Failed checks", "Mitigation"]
HDR_DETAIL = ["Engine", "Check", "Result", "Expected", "Observed"]
HDR_MITIGATION = ["Interface", "State", "Advice", "Lease until", "Reason"]
HDR_INTENT = ["Interface", "State", "Source", "Peer chassis-id", "Peer port-id",
              "Peer sys-name", "Error"]
HDR_PROFILE = ["Profile", "Used by", "Attributes"]
HDR_OVERRIDE = ["Interface", "Override", "Admin owner", "Applied", "Operator", "Left (s)", "Hold #"]

_CHECK_RESULTS = ("PASS", "FAIL", "UNKNOWN", "SKIP")

# Defaults the compiler applies when a leaf is absent (CONFIG_DB never stores a YANG default).
GLOBAL_DEFAULTS = {
    "mode": "monitor", "confirm_count": "3", "confirm_secs": "10", "release_count": "3",
    "score_pass_min": "98", "score_fail_below": "80", "lease_secs": "60",
    "systemic_pct": "25", "systemic_min_ports": "4",
    "undeclared_policy": "report", "intent_fallback": "none",
    "override_ack": "false", "hold_secs": "20", "hold_backoff": "2", "hold_max_secs": "300",
    "probe_secs": "45", "hold_max_cycles": "5", "hold_max_ports": "1", "confirm_wait": "10",
    "escalation": "release",
}
PROFILE_LEAVES = ("peer_sys_desc_regex", "peer_capabilities", "expected_pvid",
                  "expected_max_frame_size", "pfc_enable", "ets_tc_bandwidth",
                  "dcbx_required", "enforce_checks", "missing_tlv_policy")


def _s(value):
    return value.decode() if isinstance(value, bytes) else value


def read_table(db, db_name, table):
    """Return {key-suffix: {field: value}} for every `table|key` hash in db_name."""
    sep = db.get_db_separator(db_name)
    prefix = table + sep
    out = {}
    for key in db.keys(db_name, prefix + "*") or []:
        key = _s(key)
        fields = db.get_all(db_name, key)
        if not fields:
            continue
        out[key.split(sep, 1)[1]] = {_s(k): _s(v) for k, v in fields.items()}
    return out


def read_entry(db, db_name, table, key):
    sep = db.get_db_separator(db_name)
    fields = db.get_all(db_name, table + sep + key)
    return {_s(k): _s(v) for k, v in (fields or {}).items()}


def _leaf(entry, name, default="-"):
    """Leaf-lists are stored as '<name>@' in CONFIG_DB."""
    v = entry.get(name)
    if v in (None, ""):
        v = entry.get(name + "@")
    return default if v in (None, "") else v


def summary_rows(entries):
    """entries: {port: STATE_DB TOPOLOGY_VALIDATION_TABLE hash} -> table rows (pure)."""
    rows = []
    for port in natsorted(entries):
        e = entries[port]
        rows.append([port, e.get("status", "?"), e.get("failed_checks", "") or "-",
                     e.get("mitigation_state", "IDLE")])
    return rows


def _since(value):
    """COUNTERS_DB `since` (epoch seconds) -> '2026-12-02 03:10:00 UTC' (pure)."""
    import time
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(float(value))))
    except (TypeError, ValueError):
        return "-"


def mode_text(glob):
    """The configured mode, and a hint when operator-override is not armed (pure).

    glob: CONFIG_DB TOPOVALID_CONFIG|global.  Without override_ack the daemons run
    operator-override as advisory, so the line says so instead of hiding it."""
    mode = glob.get("mode") or GLOBAL_DEFAULTS["mode"]
    if mode == "operator-override" and (glob.get("override_ack") or "false") != "true":
        return "operator-override (not armed: override_ack is false, running as advisory)"
    return mode


def summary_header(node, counters, glob):
    """The lines above the port table of 'show topovalid summary' (pure).

    node: STATE_DB TOPOVALID_NODE|summary; counters: COUNTERS_DB TOPOVALID_COUNTERS:node;
    glob: CONFIG_DB TOPOVALID_CONFIG|global.  An empty counters row prints 0 and '-'."""
    lines = [("Mode", mode_text(glob))]
    if node:
        lines += [("Node admission", node.get("admission", "?")),
                  ("Topology score", node.get("topology_score", "?")),
                  ("Ports in intent", node.get("ports", "?")),
                  ("Mismatch ports", node.get("n_mismatch", "0"))]
    lines += [("Advised actions", counters.get("advised_actions", "0")),
              ("Assured actions", counters.get("assured_actions", "0")),
              ("Counters since", _since(counters.get("since")) if counters else "-")]
    if node:
        lines += [("Waived ports", node.get("waived_ports", "0")),
                  ("Rogue ports", node.get("rogue_ports", "0")),
                  ("Intent suspect", node.get("intent_suspect", "false")),
                  ("Intent source", ("%s %s" % (node.get("intent_source") or "-",
                                                node.get("intent_revision", ""))).rstrip())]
    return lines


def detail_rows(entry):
    """Per-check rows for one port from keys such as 'adjacency.chassis_id' (pure)."""
    rows = []
    for k in sorted(entry):
        parts = k.split(".")
        if len(parts) == 2 and entry[k] in _CHECK_RESULTS:
            eng, chk = parts
            rows.append([eng, chk, entry[k],
                         entry.get("%s.%s.exp" % (eng, chk), ""),
                         entry.get("%s.%s.obs" % (eng, chk), "")])
    return rows


def mitigation_rows(entries):
    return [[p, entries[p].get("state", ""),
             entries[p].get("advice") or "-", entries[p].get("lease_expires", ""),
             entries[p].get("reason", "")]
            for p in natsorted(entries)]


def status_lines(entry, mit):
    """Header lines of 'show topovalid status <if>' (pure).

    entry: STATE_DB TOPOLOGY_VALIDATION_TABLE|<if>; mit: STATE_DB TOPOVALID_MITIGATION|<if> (may be
    empty).  The CLI is the whole report in mode monitor, so it names the failed checks, the
    advice and, for a dry run, whether operator-override would hold the port (D.14.2)."""
    lines = [("Interface", entry.get("interface", "")),
             ("Status", entry.get("status")),
             ("Mitigation", "{} ({})".format(entry.get("mitigation_state", "IDLE"),
                                              entry.get("mitigation_reason", "")))]
    if entry.get("failed_checks"):
        lines.append(("Failed", entry["failed_checks"]))
    if mit.get("advice"):
        lines.append(("Advice", mit["advice"]))
    if mit.get("would_hold") == "true":
        lines.append(("Would hold", "yes: operator-override would take this port down"))
    return lines


def override_rows(entries, now):
    """Ports whose admin state topovalid owns or has just handled (pure).

    entries: {port: TOPOLOGY_VALIDATION_TABLE hash}.  Applied is APPL_DB's admin_status,
    Operator is the value topovalid restores.  Left is the remaining hold time."""
    rows = []
    for p in natsorted(entries):
        e = entries[p]
        if e.get("admin_status_owner") != "topovalid" and not e.get("override_state"):
            continue
        left = "-"
        try:
            if e.get("hold_expires_at"):
                left = "%d" % max(0, float(e["hold_expires_at"]) - now)
        except ValueError:
            pass
        rows.append([p, e.get("override_state") or "-", e.get("admin_status_owner", "operator"),
                     e.get("admin_status", "-") or "-", e.get("admin_status_operator", "-") or "-",
                     left, e.get("hold_cycle") or "-"])
    return rows


def _eff(state):
    """The effective entry intentd stored (profile and fallback already applied)."""
    import json
    try:
        return json.loads(state.get("canonical") or "{}")
    except ValueError:
        return {}


def intent_rows(config, state, effective=False):
    """One row per port in CONFIG_DB intent or STATE_DB intent state (pure).

    State: valid | invalid | waived | pending (configured, not yet compiled).
    Source: explicit | profile:<name> | device_neighbor.
    With effective=True the Peer columns show the effective values, so a profile or
    DEVICE_NEIGHBOR contribution is visible.
    """
    rows = []
    for p in natsorted(set(config) | set(state)):
        c, st = config.get(p, {}), state.get(p)
        if st is None:
            rows.append([p, "pending", "explicit", _leaf(c, "peer_chassis_id"),
                         _leaf(c, "peer_port_id"), _leaf(c, "peer_sys_name"), ""])
            continue
        if st.get("waived") == "true":
            status = "waived"
        else:
            status = "valid" if st.get("valid") == "true" else "invalid"
        e = _eff(st) if effective or p not in config else c
        rows.append([p, status, st.get("source", "explicit"), _leaf(e, "peer_chassis_id"),
                     _leaf(e, "peer_port_id"), _leaf(e, "peer_sys_name"), st.get("error", "") or "-"])
    return rows


def profile_rows(profiles, intents):
    rows = []
    for name in natsorted(profiles):
        users = natsorted(p for p, f in intents.items() if f.get("profile") == name)
        attrs = ["%s=%s" % (k, _leaf(profiles[name], k)) for k in PROFILE_LEAVES
                 if _leaf(profiles[name], k) != "-"]
        rows.append([name, ",".join(users) or "-", " ".join(attrs) or "-"])
    return rows


def config_rows(glob):
    return [[k, glob.get(k, d), "" if k in glob else "(default)"]
            for k, d in GLOBAL_DEFAULTS.items()]


def suggest_commands(lldp, ports, intents, profile=None):
    """Commands that would declare today's cabling as intent (pure; nothing is applied).

    Only PORT-table ports that have a neighbor and no intent entry yet are suggested.
    The operator reviews the output: a wrong cable that is "learned" here becomes the
    intent, so a plan from a source of truth is always preferable.
    """
    out = []
    for p in natsorted(lldp):
        if p not in ports or p in intents:
            continue
        f = lldp[p]
        cmd = ["config", "topovalid", "intent", "add", p]
        for opt, k in (("--peer-chassis-id", "lldp_rem_chassis_id"),
                       ("--peer-chassis-id-subtype", "lldp_rem_chassis_id_subtype"),
                       ("--peer-port-id", "lldp_rem_port_id"),
                       ("--peer-port-id-subtype", "lldp_rem_port_id_subtype"),
                       ("--peer-sys-name", "lldp_rem_sys_name")):
            if f.get(k):
                cmd += [opt, f[k]]
        if profile:
            cmd += ["--profile", profile]
        out.append(" ".join(shlex.quote(x) for x in cmd))
    return out


@click.group(cls=clicommon.AliasedGroup)
def topovalid():
    """Show topology assurance (topovalid) state"""
    pass


@topovalid.command()
@clicommon.pass_db
def summary(db):
    """Mode, node admission, action counters and per-interface verdicts"""
    node = read_entry(db.db, db.db.STATE_DB, STATE_NODE_TABLE, STATE_NODE_KEY)
    counters = read_entry(db.db, db.db.COUNTERS_DB, COUNTERS_NODE_TABLE, COUNTERS_NODE_KEY)
    glob = db.cfgdb.get_entry(CONFIG_GLOBAL_TABLE, "global") or {}
    for name, value in summary_header(node, counters, glob):
        click.echo("{:<16}: {}".format(name, value))
    click.echo("")
    if not node:
        click.echo("No topovalid node summary (feature disabled or no intent loaded)")
    entries = read_table(db.db, db.db.STATE_DB, STATE_PORT_TABLE)
    click.echo(tabulate(summary_rows(entries), HDR_SUMMARY, tablefmt="simple"))


@topovalid.command()
@click.argument("ifname", metavar="<interface_name>", required=True)
@clicommon.pass_db
def status(db, ifname):
    """Per-check result for one interface"""
    e = read_entry(db.db, db.db.STATE_DB, STATE_PORT_TABLE, ifname)
    if not e:
        click.echo("No topovalid state for {}".format(ifname))
        return
    mit = read_entry(db.db, db.db.STATE_DB, STATE_MITIGATION_TABLE, ifname)
    e = dict(e, interface=ifname)
    for name, value in status_lines(e, mit):
        click.echo("{:<11}: {}".format(name, value))
    click.echo("")
    click.echo(tabulate(detail_rows(e), HDR_DETAIL, tablefmt="simple"))


@topovalid.command()
@click.option("--effective", is_flag=True,
              help="Show the values topovalid evaluates (profile and DEVICE_NEIGHBOR applied)")
@clicommon.pass_db
def intent(db, effective):
    """Intent per interface: configured, and what intentd made of it"""
    config = db.cfgdb.get_table(CONFIG_INTENT_TABLE)
    state = read_table(db.db, db.db.STATE_DB, STATE_INTENT_TABLE)
    click.echo(tabulate(intent_rows(config, state, effective), HDR_INTENT, tablefmt="simple"))


@topovalid.command()
@clicommon.pass_db
def profile(db):
    """Profiles and the interfaces that use them"""
    profiles = db.cfgdb.get_table(CONFIG_PROFILE_TABLE)
    intents = db.cfgdb.get_table(CONFIG_INTENT_TABLE)
    click.echo(tabulate(profile_rows(profiles, intents), HDR_PROFILE, tablefmt="simple"))


@topovalid.command("config")
@clicommon.pass_db
def config_(db):
    """Global settings (with defaults) and intent provenance"""
    glob = db.cfgdb.get_entry(CONFIG_GLOBAL_TABLE, "global") or {}
    click.echo(tabulate(config_rows(glob), ["Setting", "Value", ""], tablefmt="simple"))
    meta = db.cfgdb.get_entry(CONFIG_META_TABLE, "current") or {}
    click.echo("")
    if meta:
        for k in ("source", "revision", "generated_at", "description"):
            click.echo("Intent {:<13}: {}".format(k, meta.get(k, "-")))
    else:
        click.echo("Intent provenance: not recorded (config topovalid meta set ...)")


@topovalid.command()
@click.option("--profile", "profile_name", help="Add --profile <name> to every command")
@clicommon.pass_db
def suggest(db, profile_name):
    """Print 'config topovalid intent add' for ports that have a neighbor but no intent.

    Nothing is applied.  Review the output: it records what is cabled today, not what
    was planned."""
    lldp = read_table(db.db, db.db.APPL_DB, "LLDP_ENTRY_TABLE")
    ports = set(db.cfgdb.get_table("PORT"))
    intents = db.cfgdb.get_table(CONFIG_INTENT_TABLE)
    cmds = suggest_commands(lldp, ports, intents, profile_name)
    click.echo("\n".join(cmds) if cmds else "# no undeclared port with an LLDP neighbor")


@topovalid.command()
@clicommon.pass_db
def mitigation(db):
    """Mitigation overlay (leased STATE_DB records; a hold request is not yet a port change)"""
    entries = read_table(db.db, db.db.STATE_DB, STATE_MITIGATION_TABLE)
    click.echo(tabulate(mitigation_rows(entries), HDR_MITIGATION, tablefmt="simple"))


@topovalid.command()
@clicommon.pass_db
def override(db):
    """operator-override: ports topovalid holds down (or has just released)"""
    import time
    glob = db.cfgdb.get_entry(CONFIG_GLOBAL_TABLE, "global") or {}
    click.echo("Mode: {}   override_ack: {}".format(glob.get("mode", "monitor"),
                                                  glob.get("override_ack", "false")))
    entries = read_table(db.db, db.db.STATE_DB, STATE_PORT_TABLE)
    rows = override_rows(entries, time.time())
    if not rows:
        click.echo("No port is held by topovalid")
        return
    click.echo(tabulate(rows, HDR_OVERRIDE, tablefmt="simple"))
    if any(r[2] == "topovalid" for r in rows):
        click.echo("\nNote: a port held by topovalid is administratively down in CONFIG_DB. "
                   "A 'config save' now would store it down.  The syslog tokens "
                   "TOPOVALID_ASSURED_PORT_DOWN and TOPOVALID_ASSURED_PORT_UP show when this window "
                   "opened and closed.\n"
                   "Restore now: config topovalid override release <interface|all>")

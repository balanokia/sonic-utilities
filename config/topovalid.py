#
# 'topovalid' group ('config topovalid ...')
#
# Every write below is operator INTENT in CONFIG_DB and goes through
# ValidatedConfigDBConnector, so sonic-yang (sonic-topovalid.yang) validates it
# like every other `config` command.  In monitor and advisory topovalid changes no
# device configuration.  In operator-override (which needs --accept-sot-change) it may
# take a mismatching hold-port down temporarily; `override release` and `override reset`
# are the operator's way back.  Turning the feature on or off is
# `config feature state topovalid <enabled|disabled>`.
#
#   config topovalid mode <monitor|advisory|operator-override> [--accept-sot-change]
#   config topovalid global [--confirm-count ...] [--hold-secs ...] [--undeclared-policy ...]
#   config topovalid override release <ifname|all>
#   config topovalid override reset
#   config topovalid profile add|unset|del <name> ...
#   config topovalid intent  add|del|unset|waive|unwaive <if> ...
#   config topovalid meta    set|clear
#

import click
import utilities_common.cli as clicommon
from jsonpatch import JsonPatchConflict

from .validated_config_db_connector import ValidatedConfigDBConnector

GLOBAL_TABLE = "TOPOVALID_CONFIG"
GLOBAL_KEY = "global"
INTENT_TABLE = "TOPOLOGY_INTENT"
PROFILE_TABLE = "TOPOLOGY_PROFILE"
META_TABLE = "TOPOLOGY_INTENT_META"
META_KEY = "current"

MODE_CHOICES = ["monitor", "advisory", "operator-override"]
STATE_ACK_TABLE = "TOPOVALID_OVERRIDE_STATE"   # STATE_DB: the only hold record (HOLDING | HELD)
PORT_TABLE = "PORT"
POLICY_CHOICES = ["unknown", "fail"]
CHECK_CHOICES = ["chassis_id", "port_id", "port_desc", "sys_name", "sys_desc", "capabilities",
                 "swap_detect", "pvid", "lag", "max_frame_size", "dcbx_pfc", "dcbx_ets"]
CAPABILITIES = ["other", "repeater", "bridge", "wlan", "router", "telephone", "docsis",
                "station", "c-vlan", "s-vlan", "tpmr"]
CHASSIS_SUBTYPES = ["chassis-component", "interface-alias", "port-component", "mac-address",
                    "network-address", "interface-name", "local"]
PORT_SUBTYPES = ["interface-alias", "port-component", "mac-address", "network-address",
                 "interface-name", "agent-circuit-id", "local"]

# CLI option (dest name) -> CONFIG_DB leaf.  Used by `unset` and by the option decorators.
ATTRIBUTE_LEAVES = ["peer_sys_desc_regex", "peer_capabilities", "expected_pvid",
                    "expected_max_frame_size", "pfc_enable", "ets_tc_bandwidth", "dcbx_required",
                    "enforce_checks", "missing_tlv_policy"]
PEER_LEAVES = ["peer_chassis_id", "peer_chassis_id_subtype", "peer_port_id",
               "peer_port_id_subtype", "peer_port_desc", "peer_sys_name", "expected_lag"]
INTENT_LEAVES = PEER_LEAVES + ATTRIBUTE_LEAVES + ["profile", "admin", "description"]
LEAF_LISTS = ("enforce_checks", "hold_checks", "hold_exclude")


class IfList(click.ParamType):
    """Comma separated interface names (Ethernet...)."""
    name = "iflist"

    def convert(self, value, param, ctx):
        items = [x.strip() for x in str(value).split(",") if x.strip()]
        if not items or any(not x.startswith("Ethernet") for x in items):
            self.fail("comma separated Ethernet names, e.g. Ethernet0,Ethernet4", param, ctx)
        return items


class Subtype(click.ParamType):
    """Subtype as 1..7 or one of the IEEE 802.1AB names (same set as the YANG typedef)."""
    name = "subtype"

    def __init__(self, names):
        self.names = names

    def convert(self, value, param, ctx):
        v = str(value).strip().lower()
        if v.isdigit() and 1 <= int(v) <= 7:
            return v
        if v in self.names:
            return v
        self.fail("use 1-7 or one of: {}".format(", ".join(self.names)), param, ctx)


class CsvChoice(click.ParamType):
    """Comma separated list restricted to a set of names."""
    name = "csv"

    def __init__(self, names):
        self.names = names

    def convert(self, value, param, ctx):
        items = [x.strip().lower() for x in str(value).split(",") if x.strip()]
        bad = [x for x in items if x not in self.names]
        if not items or bad:
            self.fail("unknown: {} (choose from {})".format(",".join(bad) or value,
                                                           ", ".join(self.names)), param, ctx)
        return items


def attribute_options(f):
    """Options that may sit in a profile or directly on an intent entry."""
    for opt in reversed([
        click.option("--peer-sys-desc-regex", help="Regex for System Description (TLV 6)"),
        click.option("--peer-capabilities", type=CsvChoice(CAPABILITIES),
                     help="Capabilities that must be enabled, e.g. router,bridge"),
        click.option("--expected-pvid", type=click.IntRange(1, 4094)),
        click.option("--expected-max-frame-size", type=click.IntRange(64, 16000)),
        click.option("--pfc-enable", help="Comma-separated priorities 0-7, e.g. 3,4"),
        click.option("--ets-tc-bandwidth", help="tc:percent list, e.g. 3:50,4:50"),
        click.option("--dcbx-required/--no-dcbx-required", default=None),
        click.option("--enforce-checks", type=CsvChoice(CHECK_CHOICES),
                     help="Checks that can yield MISMATCH (replaces the list)"),
        click.option("--missing-tlv-policy", type=click.Choice(POLICY_CHOICES)),
    ]):
        f = opt(f)
    return f


def _config_db(db):
    return ValidatedConfigDBConnector(db.cfgdb)


def _validate_interface(ctx, db, ifname):
    from config.main import interface_name_is_valid
    if interface_name_is_valid(db.cfgdb, ifname) is False:
        ctx.fail("Interface name is invalid. Please enter a valid interface name!!")


def _fields(options):
    """Click options -> CONFIG_DB fields.  None means 'not given'; lists stay lists."""
    out = {}
    for k, v in options.items():
        if v is None:
            continue
        if isinstance(v, list):
            out[k] = v if k in LEAF_LISTS else ",".join(v)     # leaf-list vs comma string leaf
        else:
            out[k] = str(v).lower() if isinstance(v, bool) else str(v)
    return out


def _save(ctx, fn, *args):
    try:
        fn(*args)
    except (ValueError, JsonPatchConflict) as exc:
        ctx.fail("Failed to save to ConfigDB. Error: {}".format(exc))


def _merge(ctx, db, table, key, fields):
    """Add or change only the given leaves; everything already there is kept."""
    config_db = _config_db(db)
    entry = config_db.get_entry(table, key) or {}
    entry.update(fields)
    _save(ctx, config_db.set_entry, table, key, entry)


def _remove_leaves(ctx, db, table, key, names, allowed):
    config_db = _config_db(db)
    entry = config_db.get_entry(table, key)
    if not entry:
        ctx.fail("{} {} does not exist".format(table, key))
    for n in names:
        if n not in allowed:
            ctx.fail("Unknown field {}; choose from {}".format(n, ", ".join(allowed)))
        entry.pop(n, None)
    if not entry:
        ctx.fail("That would leave {} {} empty; use 'del' to remove it".format(table, key))
    _save(ctx, config_db.set_entry, table, key, entry)


def _delete(ctx, db, table, key):
    _save(ctx, _config_db(db).set_entry, table, key, None)


def _held_ports(db):
    """{ifname: row} for every STATE_DB TOPOVALID_OVERRIDE_STATE row in state HOLDING or HELD."""
    sdb = db.db
    out = {}
    for key in sdb.keys(sdb.STATE_DB, STATE_ACK_TABLE + "|*") or []:
        key = key.decode() if isinstance(key, bytes) else key
        row = sdb.get_all(sdb.STATE_DB, key) or {}
        row = {(k.decode() if isinstance(k, bytes) else k): (v.decode() if isinstance(v, bytes) else v)
               for k, v in row.items()}
        if row.get("state") in ("HOLDING", "HELD"):
            out[key.split("|", 1)[1]] = row
    return out


def _close_row(db, ifname):
    """The operator took the port back: the hold row is no longer an ownership record."""
    import time
    sdb = db.db
    key = "{}|{}".format(STATE_ACK_TABLE, ifname)
    for field, value in (("state", "SUPERSEDED"), ("reason", "operator override release"),
                         ("since", "%.0f" % time.time()), ("expires_at", "")):
        sdb.set(sdb.STATE_DB, key, field, value)


@click.group(cls=clicommon.AliasedGroup)
def topovalid():
    """Configure topology assurance (topovalid)"""
    pass


@topovalid.command()
@click.argument("mode", type=click.Choice(MODE_CHOICES))
@click.pass_context
@clicommon.pass_db
@click.option("--accept-sot-change", is_flag=True,
              help="operator-override only: accept that topovalid may write PORT admin_status "
                   "of mismatching ports, so CONFIG_DB is no longer solely your view")
def mode(db, ctx, mode, accept_sot_change):
    """Set the global mode, the only dial.  monitor: the CLI only.  advisory: the CLI, the
    advice and one syslog ERR line.  operator-override: the same, and a mismatching port is
    taken down temporarily (limits: hold-exclude, hold-max-ports; needs --accept-sot-change)"""
    if mode == "operator-override":
        if not accept_sot_change:
            ctx.fail("operator-override lets topovalid write PORT admin_status of a port whose "
                     "identity check fails (never a LAG member, never a port in hold-exclude, at most "
                     "hold-max-ports at a time).  Repeat with --accept-sot-change to confirm.")
        _merge(ctx, db, GLOBAL_TABLE, GLOBAL_KEY, {"mode": mode, "override_ack": "true"})
        click.echo("operator-override on.  A held port is admin_status down in CONFIG_DB while a "
                   "hold lasts.  A 'config save' during a hold stores the port down (the hold row "
                   "is volatile, so a reboot does not bring it back up).  The syslog tokens "
                   "TOPOVALID_ASSURED_PORT_DOWN and TOPOVALID_ASSURED_PORT_UP bracket every such "
                   "window.  Undo at any time: config topovalid override release all")
    else:
        # leaving operator-override withdraws the acknowledgement; entering it again asks again
        _merge(ctx, db, GLOBAL_TABLE, GLOBAL_KEY, {"mode": mode, "override_ack": "false"})


@topovalid.command("global")
@click.option("--confirm-count", type=click.IntRange(1, 100))
@click.option("--confirm-secs", type=click.FloatRange(0, 3600))
@click.option("--release-count", type=click.IntRange(1, 100))
@click.option("--score-pass-min", type=click.FloatRange(0, 100))
@click.option("--score-fail-below", type=click.FloatRange(0, 100))
@click.option("--lease-secs", type=click.IntRange(10, 3600))
@click.option("--systemic-pct", type=click.FloatRange(1, 100))
@click.option("--systemic-min-ports", type=click.IntRange(1, 4096))
@click.option("--undeclared-policy", type=click.Choice(["report", "ignore"]),
              help="Neighbor on a port without intent: report as rogue, or ignore")
@click.option("--intent-fallback", type=click.Choice(["none", "device_neighbor"]),
              help="Use DEVICE_NEIGHBOR as intent for ports that have none")
@click.option("--hold-secs", type=click.IntRange(5, 3600), help="operator-override: first hold, seconds")
@click.option("--hold-backoff", type=click.IntRange(1, 10), help="each further hold is this many times longer")
@click.option("--hold-max-secs", type=click.IntRange(5, 3600), help="upper bound of one hold")
@click.option("--probe-secs", type=click.IntRange(10, 600), help="wait for a fresh neighbor after a release")
@click.option("--hold-max-cycles", type=click.IntRange(1, 20), help="holds per episode before escalation")
@click.option("--hold-max-ports", type=click.IntRange(1, 64), help="ports held at the same time")
@click.option("--confirm-wait", type=click.IntRange(2, 120), help="seconds assured waits for APPL_DB")
@click.option("--hold-checks", type=CsvChoice(CHECK_CHOICES), help="failed checks that may cause a hold (replaces the list)")
@click.option("--hold-exclude", type=IfList(), help="ports that are never held (replaces the list)")
@click.option("--escalation", type=click.Choice(["release", "quarantine"]),
              help="after hold-max-cycles: release the port, or keep it down until released by the operator")
@click.pass_context
@clicommon.pass_db
def global_(db, ctx, **options):
    """Tune overlay limits, scoring and intent scope"""
    for k in ("score_pass_min", "score_fail_below"):
        if options.get(k) is not None:
            options[k] = "%.1f" % options[k]
    fields = _fields(options)
    if not fields:
        ctx.fail("Nothing to set: give at least one option")
    _merge(ctx, db, GLOBAL_TABLE, GLOBAL_KEY, fields)


# ----------------------------------------------------------------- profile
@topovalid.group(cls=clicommon.AliasedGroup)
def override():
    """operator-override: take the port back from topovalid"""
    pass


@override.command("release")
@click.argument("target", metavar="<interface_name|all>")
@click.pass_context
@clicommon.pass_db
def override_release(db, ctx, target):
    """Restore admin_status up on ports topovalid holds down (STATE_DB rows HOLDING or
    HELD).  Works without any topovalid daemon (the kill switch).  Order: CONFIG_DB
    admin_status first, then the row is closed as SUPERSEDED (the operator took the port
    back, so topovalid does not hold it again until the mismatch clears or
    'override reset')."""
    config_db = _config_db(db)
    held = _held_ports(db)
    ports = sorted(held) if target == "all" else [target]
    if target != "all" and target not in held:
        ctx.fail("{0} is not held by topovalid (no HOLDING/HELD row).  If the port is down "
                 "for another reason: config interface startup {0}".format(target))
    for ifname in ports:
        port = config_db.get_entry(PORT_TABLE, ifname) or {}
        if port:
            port["admin_status"] = "up"
            _save(ctx, config_db.set_entry, PORT_TABLE, ifname, port)
        _close_row(db, ifname)
        click.echo("{}: admin_status up restored, hold row closed".format(ifname))
    if not ports:
        click.echo("No port is held by topovalid")


@override.command("reset")
@click.pass_context
@clicommon.pass_db
def override_reset(db, ctx):
    """Forget operator latches and running episodes (a 'hold-refused' or
    'hold-superseded' port may then be held again).  Does not touch any port."""
    cur = (db.cfgdb.get_entry(GLOBAL_TABLE, GLOBAL_KEY) or {}).get("override_epoch", "0")
    try:
        nxt = str(int(cur) + 1)
    except ValueError:
        nxt = "1"
    _merge(ctx, db, GLOBAL_TABLE, GLOBAL_KEY, {"override_epoch": nxt})


@topovalid.group(cls=clicommon.AliasedGroup)
def profile():
    """Reusable attribute and policy sets"""
    pass


@profile.command("add")
@click.argument("name", metavar="<profile_name>", required=True)
@attribute_options
@click.option("--description")
@click.pass_context
@clicommon.pass_db
def profile_add(db, ctx, name, **options):
    """Add or update a profile (existing fields are kept)"""
    fields = _fields(options)
    if not fields:
        ctx.fail("Nothing to set: give at least one option")
    _merge(ctx, db, PROFILE_TABLE, name, fields)


@profile.command("unset")
@click.argument("name", metavar="<profile_name>", required=True)
@click.argument("fields", nargs=-1, required=True)
@click.pass_context
@clicommon.pass_db
def profile_unset(db, ctx, name, fields):
    """Remove individual fields from a profile, e.g. 'unset leaf-uplink pfc_enable'"""
    _remove_leaves(ctx, db, PROFILE_TABLE, name, fields, ATTRIBUTE_LEAVES + ["description"])


@profile.command("del")
@click.argument("name", metavar="<profile_name>", required=True)
@click.pass_context
@clicommon.pass_db
def profile_del(db, ctx, name):
    """Remove a profile that no interface uses"""
    users = sorted(p for p, f in db.cfgdb.get_table(INTENT_TABLE).items() if f.get("profile") == name)
    if users:
        ctx.fail("Profile {} is used by {}".format(name, ", ".join(users)))
    _delete(ctx, db, PROFILE_TABLE, name)


# ------------------------------------------------------------------ intent
@topovalid.group(cls=clicommon.AliasedGroup)
def intent():
    """Per-interface intent"""
    pass


@intent.command()
@click.argument("ifname", metavar="<interface_name>", required=True)
@click.option("--profile", "profile_name", help="Take unset attributes from this profile")
@click.option("--peer-chassis-id")
@click.option("--peer-chassis-id-subtype", type=Subtype(CHASSIS_SUBTYPES))
@click.option("--peer-port-id")
@click.option("--peer-port-id-subtype", type=Subtype(PORT_SUBTYPES))
@click.option("--peer-port-desc")
@click.option("--peer-sys-name")
@click.option("--expected-lag", help="PortChannel name, or 'none'")
@attribute_options
@click.option("--description", help="Free text, e.g. cable id or change ticket")
@click.pass_context
@clicommon.pass_db
def add(db, ctx, ifname, profile_name, **options):
    """Add or update the intent for an interface (existing fields are kept)"""
    _validate_interface(ctx, db, ifname)
    fields = _fields(options)
    if profile_name:
        fields["profile"] = profile_name
    if not fields:
        ctx.fail("Nothing to set: give at least one option")
    _merge(ctx, db, INTENT_TABLE, ifname, fields)


@intent.command("del")
@click.argument("ifname", metavar="<interface_name>", required=True)
@click.pass_context
@clicommon.pass_db
def delete(db, ctx, ifname):
    """Remove the intent for an interface"""
    _delete(ctx, db, INTENT_TABLE, ifname)


@intent.command()
@click.argument("ifname", metavar="<interface_name>", required=True)
@click.argument("fields", nargs=-1, required=True)
@click.pass_context
@clicommon.pass_db
def unset(db, ctx, ifname, fields):
    """Remove individual fields, e.g. 'unset Ethernet0 expected_pvid profile'"""
    _remove_leaves(ctx, db, INTENT_TABLE, ifname, fields, INTENT_LEAVES)


@intent.command()
@click.argument("ifname", metavar="<interface_name>", required=True)
@click.option("--description", help="Why, e.g. a change ticket")
@click.pass_context
@clicommon.pass_db
def waive(db, ctx, ifname, description):
    """Stop evaluating an interface (planned work).  A mitigation is withdrawn and the
    interface is not reported as rogue.  Creates the entry if there is none."""
    _validate_interface(ctx, db, ifname)
    fields = {"admin": "disabled"}
    if description:
        fields["description"] = description
    _merge(ctx, db, INTENT_TABLE, ifname, fields)


@intent.command()
@click.argument("ifname", metavar="<interface_name>", required=True)
@click.pass_context
@clicommon.pass_db
def unwaive(db, ctx, ifname):
    """Resume evaluating an interface"""
    _remove_leaves(ctx, db, INTENT_TABLE, ifname, ["admin"], INTENT_LEAVES)


# -------------------------------------------------------------------- meta
@topovalid.group(cls=clicommon.AliasedGroup)
def meta():
    """Provenance of the intent (who produced it, which revision)"""
    pass


@meta.command("set")
@click.option("--source", type=click.Choice(["ztp", "controller", "manual", "other"]))
@click.option("--revision", help="Plan revision or commit id")
@click.option("--generated-at", help="Timestamp of the source, e.g. 2026-11-28T09:00:00Z")
@click.option("--description")
@click.pass_context
@clicommon.pass_db
def meta_set(db, ctx, **options):
    """Record where the loaded intent came from (shown in 'show topovalid summary')"""
    fields = _fields(options)
    if not fields:
        ctx.fail("Nothing to set: give at least one option")
    _merge(ctx, db, META_TABLE, META_KEY, fields)


@meta.command("clear")
@click.pass_context
@clicommon.pass_db
def meta_clear(db, ctx):
    """Remove the provenance record"""
    _delete(ctx, db, META_TABLE, META_KEY)

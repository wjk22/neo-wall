"""Read Fail2ban's resolved settings, live jail state and recorded log matches."""
import configparser
import datetime
import glob
import json
import logging
import pathlib
import re
import sqlite3
import sys

from fail2ban.client.configreader import ConfigReaderUnshared
from fail2ban.client.configurator import Configurator
from fail2ban.client.csocket import CSocket
from fail2ban.server.mytime import MyTime
from fail2ban.server.ticket import Ticket
from fail2ban.version import version

logging.disable(logging.CRITICAL)

SETTINGS = (
    "enabled", "backend", "logpath", "journalmatch", "filter", "banaction",
    "action", "port", "protocol", "maxretry", "findtime", "bantime",
    "bantime.increment", "ignoreip",
)


class JailConfig(ConfigReaderUnshared):
    def __init__(self):
        super().__init__()
        self.sources = {}

    def _getSharedSCPWI(self, filename):
        cfg, read = super()._getSharedSCPWI(filename)
        if read:
            for option in cfg.get_defaults():
                self.sources["DEFAULT", option] = filename
            for section, settings in cfg.get_sections().items():
                for option in settings:
                    self.sources[section, option] = filename
        return cfg, read

    def jail(self, name):
        settings = {}
        for option in SETTINGS:
            if self.has_option(name, option):
                section = name if option in self.get_sections()[name] else "DEFAULT"
                settings[option] = {
                    "value": self.get(name, option),
                    "file": self.sources.get((section, option), ""),
                }
        def value(key):
            return settings.get(key, {}).get("value", "")

        journal = value("backend").startswith("systemd")
        paths = []
        missing = []
        if not journal:
            for entry in value("logpath").splitlines():
                pattern = re.sub(r"\s+(head|tail)\s*$", "", entry.strip())
                if pattern:
                    paths.append(pattern)
                    if not any(pathlib.Path(f).is_file() for f in glob.glob(pattern)):
                        missing.append(pattern)
        return {
            "name": name,
            "enabled": self.getboolean(name, "enabled", fallback=False),
            "settings": settings,
            "journal": journal,
            "paths": paths,
            "missing": missing,
            "retries": self.getint(name, "maxretry", fallback=0),
            "findtime": MyTime.str2seconds(value("findtime") or "0"),
            "bantime": MyTime.str2seconds(value("bantime") or "0"),
        }


def client():
    conf = ConfigReaderUnshared()
    if not conf.read("fail2ban"):
        raise ValueError("could not read fail2ban.conf")
    return CSocket(conf.get("Definition", "socket", fallback="/run/fail2ban/fail2ban.sock"), timeout=2)


def request(sock, *args):
    code, response = sock.send(args)
    if code != 0:
        raise ValueError(str(response))
    return response


def bans(sock, jail):
    result = []
    for line in request(sock, "get", jail, "banip", "--with-time"):
        parsed = re.fullmatch(r"(\S+)\s+(\S+ \S+) \+ (-?\d+) = (\S+ \S+)", line)
        if not parsed:
            raise ValueError("unrecognized ban timestamp")
        ip, start, duration, end = parsed.groups()
        result.append({"address": ip, "start": start, "end": "" if duration == "-1" else end})
    return sorted(result, key=lambda ban: ban["start"], reverse=True)


def inspect(running):
    output = {"version": version, "jails": []}
    try:
        cfg = JailConfig()
        if not cfg.read("jail"):
            raise ValueError("could not read jail.conf")
        for name in sorted(cfg.get_sections()):
            if name == "INCLUDES" or name.startswith("KNOWN/"):
                continue
            try:
                output["jails"].append(cfg.jail(name))
            except (ValueError, configparser.Error) as err:
                output["jails"].append({"name": name, "error": str(err)})
    except (ValueError, configparser.Error, OSError) as err:
        output["error"] = str(err)
    if not running:
        return output

    try:
        sock = client()
        try:
            active = dict(request(sock, "status"))["Jail list"].split(", ")
            jails = {jail["name"]: jail for jail in output["jails"]}
            for name in filter(None, active):
                if name not in jails:
                    jails[name] = {"name": name}
                    output["jails"].append(jails[name])
                jail = jails[name]
                jail["active"] = True
                try:
                    status = dict(request(sock, "status", name))
                    filters = dict(status["Filter"])
                    jail["live_source"] = (
                        "systemd journal" if "Journal matches" in filters
                        else ", ".join(filters.get("File list", []))
                    )
                    jail["count"] = dict(status["Actions"])["Currently banned"]
                    jail["actions"] = request(sock, "get", name, "actions")
                    jail["bans"] = bans(sock, name)
                except (ValueError, KeyError) as err:
                    jail["runtime_error"] = str(err)
            output["runtime_read"] = True
        finally:
            sock.close()
    except (ValueError, OSError, KeyError, configparser.Error) as err:
        output["runtime_error"] = str(err)
    return output


def ssh_port_issue(ports):
    """Check the compiled action before a History SSH restore reloads the jail."""
    config = Configurator()
    config.readAll()
    if not config.getOptions("sshd", ignoreWrong=False):
        return "Could not read the restored sshd jail configuration."
    config.convertToProtocol()
    commands = config.getConfigStream()
    if not any(cmd[:2] == ["add", "sshd"] for cmd in commands):
        return ""  # A disabled historical jail stays disabled.

    wanted = set(ports.split(","))
    for cmd in commands:
        if cmd[:3] != ["multi-set", "sshd", "action"]:
            continue
        if cmd[3] not in ("nftables", "nftables-multiport", "nftables-allports"):
            continue
        opts = dict(cmd[4])
        start = opts.get("actionstart", "")
        protocol = opts.get("protocol", "")
        if "type filter hook input " not in start or "tcp" not in {p.strip() for p in protocol.split(",")}:
            continue
        source = "<addr_family> saddr @<addr_set>"
        if fr"meta l4proto \{{ {protocol} \}} {source}" in start:
            return ""
        port = opts.get("port", "")
        # Inspect the compiled rule too. A custom action can override the
        # jail's port setting or use a fixed port in its command.
        rule = fr"$proto dport \{{ $(echo '{port}' | sed s/:/-/g) \}} {source}"
        values = {value.strip() for value in port.split(",")}
        if "ssh" in values:
            values.add("22")
        if rule in start and wanted <= values:
            return ""
    return f"Could not verify that the restored sshd ban action covers TCP ports {ports}."


def matches(jail, address, start):
    sock = client()
    try:
        filename = request(sock, "get", "dbfile")
    finally:
        sock.close()
    if not filename or filename == ":memory:":
        return []
    timestamp = datetime.datetime.fromisoformat(start).timestamp()
    uri = pathlib.Path(filename).resolve().as_uri() + "?mode=ro"
    with sqlite3.connect(uri, uri=True, timeout=1) as db:
        row = db.execute(
            "SELECT data FROM bips WHERE jail = ? AND ip = ? "
            "AND timeofban BETWEEN ? AND ?",
            (jail, address, timestamp - 1, timestamp + 1),
        ).fetchone()
    return Ticket(ip=address, data=json.loads(row[0])).getMatches() if row and row[0] else []


if sys.argv[1] == "matches":
    print(json.dumps(matches(*sys.argv[2:])))
elif sys.argv[1] == "ssh-ports":
    print(json.dumps(ssh_port_issue(sys.argv[2])))
else:
    print(json.dumps(inspect(sys.argv[1] == "live")))

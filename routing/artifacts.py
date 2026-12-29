"""Write matching rule sources, text exports and checked SRS files into a staging directory."""

from __future__ import annotations

from collections.abc import Collection, Iterable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Network, IPv6Network
from itertools import chain
from pathlib import Path
from typing import Any

from .compiler import compile_and_verify
from .datasets import PRESET_FILES
from .errors import BuildError
from .policy import EXCEPTIONS
from .util import file_sha256, write_json

Network = IPv4Network | IPv6Network


def domain_lines(groups: dict[str, list[str]]) -> Iterable[str]:
    return chain(
        ("full:" + name for name in groups.get("domain", ())),
        ("domain:" + name for name in groups.get("domain_suffix", ())),
        groups.get("ip_cidr", ()),
    )


@dataclass(frozen=True)
class Compiled:
    compiler: dict[str, Any]
    srs_bytes: int


@dataclass(frozen=True)
class Writer:
    directory: Path
    executable: Path
    version: int
    sing_box_version: str

    def _write(self, tag: str, rules: list[dict[str, Any]], lines: Iterable[str], *, networks_only: bool = False, newline: str | None = None) -> Compiled:
        basename = PRESET_FILES[tag].removesuffix(".srs")
        write_json(self.directory / (basename + ".json"), {"version": self.version, "rules": rules})
        with (self.directory / (basename + ".txt")).open("w", encoding="utf-8", newline=newline) as stream:
            for line in lines:
                stream.write(line + "\n")
        result = compile_and_verify(self.directory, self.executable, self.version, basename, networks_only=networks_only)
        if result["version"] != "sing-box version " + self.sing_box_version:
            raise BuildError("Unexpected compiler version; update the tool lock explicitly")
        return Compiled(result, (self.directory / PRESET_FILES[tag]).stat().st_size)

    def domains(self, tag: str, exact: Collection[str], suffix: Collection[str], direct_ips: Sequence[Network] = ()) -> Compiled:
        groups: dict[str, list[str]] = {}
        if exact:
            groups["domain"] = sorted(exact)
        if suffix:
            groups["domain_suffix"] = sorted(suffix)
        if direct_ips:
            groups["ip_cidr"] = [str(n) for n in direct_ips]
        rules = [groups] if groups or tag != EXCEPTIONS else []
        return self._write(tag, rules, domain_lines(groups), newline=None if tag == EXCEPTIONS else "\n")

    def networks(self, tag: str, networks: Sequence[Network], *, udp_rules: list[dict[str, Any]] | None = None) -> Compiled:
        prefixes = [str(n) for n in networks]
        rules = [{"ip_cidr": prefixes}] if udp_rules is None else udp_rules
        return self._write(tag, rules, prefixes, networks_only=udp_rules is None)


def registry_output(networks: Sequence[Network], compiled: Compiled) -> dict[str, Any]:
    return {
        "total_prefixes": len(networks),
        "ipv4_prefixes": sum(n.version == 4 for n in networks),
        "ipv6_prefixes": sum(n.version == 6 for n in networks),
        "prefixes": [str(n) for n in networks],
        "srs_bytes": compiled.srs_bytes,
    }


def finish(directory: Path, manifest: dict[str, Any], report: str) -> None:
    write_json(directory / "manifest.json", manifest)
    (directory / "report.html").write_text(report, encoding="utf-8")
    checksums = "".join(f"{file_sha256(path)}  {path.name}\n" for path in sorted(directory.iterdir()) if path.is_file())
    (directory / "SHA256SUMS").write_bytes(checksums.encode("ascii"))

"""Offline Snort Community probes and comparison. Private inputs stay in work.

Only the final allowlisted report is public. Exceptions and child output may
contain signatures and must never be formatted into a public error message.
"""
import hashlib
import ipaddress
import itertools
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import tarfile
import urllib.parse

import make_probes

VERSION = "3.9.2.0"
HOME_NET = ["192.168.0.0/16", "10.0.0.0/8", "172.16.0.0/12"]
EXTERNAL_NET = "!$HOME_NET"
RULE_PATH = "snort3-community-rules/snort3-community.rules"
HEADERS = {"host": "host", "user-agent": "user_agent", "referer": "referer", "cookie": "cookie", "content-type": "content_type", "content-encoding": "content_encoding", "cache-control": "cache_control", "accept": "accept", "connection": "connection", "accept-encoding": "accept_encoding", "accept-language": "accept_language", "pragma": "pragma"}
HEADER_TOKEN = re.compile(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
VALUE_HEADERS = (b"User-Agent", b"Referer", b"Cache-Control", b"Pragma", b"Accept", b"Accept-Language")
MARKS = ("percent_encoding", "uri_plus", "multipart_file", "unknown_header_value", "trailing_header_crlf", "missing_record_body")


def split_options(text, delimiter=";"):
    result, start, quoted, escaped = [], 0, False, False
    for index, char in enumerate(text):
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == '"':
            quoted = not quoted
        elif char == delimiter and not quoted:
            result.append(text[start:index].strip())
            start = index + 1
    if quoted or escaped:
        raise ValueError("syntax")
    result.append(text[start:].strip())
    return result


def options(line):
    body = line.split("(", 1)[1].rstrip().removesuffix(")")
    return [(k.strip(), v.strip()) for item in split_options(body) if item for k, _, v in [item.partition(":")]]


def literal(text):
    text = text.strip().removeprefix("!").strip()
    if not text.startswith('"') or not text.endswith('"'):
        raise ValueError("literal")
    out, index, text = bytearray(), 0, text[1:-1]
    while index < len(text):
        char = text[index]
        if char == "|":
            end = text.index("|", index + 1)
            out.extend(bytes.fromhex(text[index + 1:end]))
            index = end + 1
        elif char == "\\":
            index += 1
            out.extend(text[index].encode("latin1"))
            index += 1
        else:
            out.extend(char.encode("latin1"))
            index += 1
    return bytes(out)


def regex_witness(value):
    """Bounded witnesses for ordinary PCRE constructs; uncertain syntax is untested."""
    text = value.strip()
    if not (text.startswith('"') and text.endswith('"')):
        raise ValueError("regex")
    text = text[1:-1].replace('\\"', '"')
    end = text.rindex("/")
    expression = text[1:end]
    # PCRE horizontal whitespace has no Python equivalent. Space/tab are
    # sufficient witnesses; keep escaped backslashes and character classes.
    translated, index, in_class = [], 0, False
    while index < len(expression):
        char = expression[index]
        if char == "\\" and index + 1 < len(expression):
            escaped = expression[index + 1]
            translated.append(r" \t" if in_class and escaped == "h" else r"[ \t]" if escaped == "h" else expression[index:index + 2])
            index += 2
            continue
        if char in "[]":
            in_class = char == "["
        translated.append(char)
        index += 1
    expression = "".join(translated)
    # Python's parser is used only for synthesis, never for either engine's verdict.
    try:
        from re import _parser, _constants as c
    except ImportError:  # Python 3.9/3.10 local replay.
        import sre_parse as _parser
        import sre_constants as c
    flags = sum(flag for name, flag in (("i", re.I), ("m", re.M), ("s", re.S), ("x", re.X)) if name in text[end + 1:])
    tree = _parser.parse(expression, flags)
    def category(code):
        digit, space = set(range(48, 58)), set(b" \t\r\n\v\f")
        word = digit | set(range(65, 91)) | set(range(97, 123)) | {95}
        positive = {c.CATEGORY_DIGIT: digit, c.CATEGORY_SPACE: space, c.CATEGORY_WORD: word, c.CATEGORY_LINEBREAK: {10}}
        negative = {c.CATEGORY_NOT_DIGIT: digit, c.CATEGORY_NOT_SPACE: space, c.CATEGORY_NOT_WORD: word, c.CATEGORY_NOT_LINEBREAK: {10}}
        if code in positive:
            return positive[code]
        if code in negative:
            return set(range(256)) - negative[code]
        raise ValueError("unsupported regex category")
    def choose(candidates):
        printable = candidates & set(range(32, 127))
        return min(printable or candidates)
    def emit(nodes, depth=0):
        if depth > 32:
            raise ValueError("regex depth")
        out = bytearray()
        for op, arg in nodes:
            if op == c.LITERAL:
                out.append(arg)
            elif op == c.NOT_LITERAL:
                out.append(65 if arg != 65 else 66)
            elif op == c.ANY:
                out.extend(b"A")
            elif op == c.IN:
                negate = arg and arg[0][0] == c.NEGATE
                choices = set()
                for code, item in arg:
                    if code == c.LITERAL:
                        choices.add(item)
                    elif code == c.RANGE:
                        choices.update(range(item[0], min(item[1], 255) + 1))
                    elif code == c.CATEGORY:
                        choices.update(category(item))
                candidates = set(range(32, 127)) - choices if negate else choices
                out.append(choose(candidates))
            elif op in (c.MAX_REPEAT, c.MIN_REPEAT, getattr(c, "POSSESSIVE_REPEAT", None)):
                low, high, child = arg
                if low > 2048:
                    raise ValueError("repeat")
                out.extend(emit(child, depth + 1) * (low if high == 0 else max(low, 1)))
            elif op == c.SUBPATTERN:
                out.extend(emit(arg[-1], depth + 1))
            elif op == c.BRANCH:
                out.extend(emit(arg[1][0], depth + 1))
            elif op == c.CATEGORY:
                out.append(choose(category(arg)))
            elif op == c.AT:
                pass
            else:
                raise ValueError("unsupported regex witness")
            if len(out) > 8192:
                raise ValueError("witness limit")
        return bytes(out)
    return emit(tree)


def address_terms(value):
    value = value.strip()
    if value.startswith("["):
        return [part.strip() for part in value[1:-1].split(",")]
    return [value]


def address_matches(value, candidate):
    if value.startswith("!"):
        return not address_matches(value[1:], candidate)
    terms = address_terms(value)
    if len(terms) > 1:
        positive = [v for v in terms if not v.startswith("!")]
        negative = [v[1:] for v in terms if v.startswith("!")]
        return (not positive or any(address_matches(v, candidate) for v in positive)) and not any(address_matches(v, candidate) for v in negative)
    if value == "any":
        return True
    if value.startswith("$"):
        home = any(ipaddress.ip_address(candidate) in ipaddress.ip_network(n) for n in HOME_NET)
        return not home if value == "$EXTERNAL_NET" else home
    return ipaddress.ip_address(candidate) in ipaddress.ip_network(value, strict=False)


def choose_address(value):
    candidates = ["198.51.100.1", "10.0.0.1", "192.168.0.1", "172.16.0.1", "203.0.113.1"]
    for term in address_terms(value.lstrip("!")):
        if not term.startswith(("$", "!")) and term != "any":
            network = ipaddress.ip_network(term, strict=False)
            if network.version == 4:
                candidates += [str(network.network_address), str(network.broadcast_address)]
    return next(c for c in candidates if address_matches(value, c))


def choose_port(value, default):
    if value == "any" or value.startswith("$"):
        return default
    if value.startswith("!"):
        return next(p for p in (default, 80, 8080, 40000) if p != int(value[1:]))
    first = value.strip("[]").split(",")[0].split(":")[0]
    return int(first) if first else default


def synthesize(line):
    """Construct one complete HTTP transaction from the original source options."""
    opts = options(line)
    flow = next((v for k, v in opts if k == "flow"), "")
    response = any(v.strip() in ("to_client", "from_server") for v in flow.split(",")) or any(k in ("http_stat_code", "http_stat_msg") for k, _ in opts)
    head = re.findall(r"!?\[[^]]*\]|\S+", line.split("(", 1)[0])
    if len(head) == 2:
        src, dst, sport, dport = "198.51.100.1", "10.0.0.1", 40000, 80
    else:
        src, sport, dst, dport = choose_address(head[2]), choose_port(head[3], 80 if response else 40000), choose_address(head[5]), choose_port(head[6], 40000 if response else 80)
    client, server, client_port, server_port = (dst, src, dport, sport) if response else (src, dst, sport, dport)
    buffers, lengths, negative_headers, sticky = {}, {}, [], None
    for key, value in opts:
        if key.startswith("http_") or key == "file_data":
            sticky = key + (":" + value if value else "")
            buffers.setdefault(sticky, bytearray())
        elif key in ("content", "pcre"):
            if sticky is None:
                raise ValueError("no buffer")
            parts = split_options(value, ",") if key == "content" else [value]
            if parts[0].lstrip().startswith("!"):
                if key == "content" and (sticky == "http_header" or sticky.startswith("http_header:field ")):
                    negative_headers.append((sticky, literal(parts[0]).lower()))
                continue  # Negative conditions are checked by the actual engines.
            data = literal(parts[0]) if key == "content" else regex_witness(parts[0])
            current = buffers[sticky]
            modifiers = dict((k, v) for item in parts[1:] for k, _, v in [item.partition(" ")])
            offset = int(modifiers.get("offset", 0))
            distance = int(modifiers.get("distance", 0))
            position = max(offset, len(current) + distance, 0)
            if position > 8192 or len(data) + position > 16384:
                raise ValueError("probe size")
            current.extend(b"A" * max(0, position - len(current)))
            if key == "pcre" and current and bytes(current) in data:
                current[:] = data
            elif key != "pcre" or data not in current:
                current.extend(data)
        elif key == "bufferlen" and sticky:
            if sticky in ("http_raw_uri", "http_uri"):
                lengths.setdefault(sticky, []).append(value)
                continue
            # Satisfy simple length lower bounds; the reference verdict verifies it.
            match = re.fullmatch(r"\s*([>=]*)\s*(\d+)\s*", value)
            if match:
                length = int(match[2]) + int(match[1] == ">")
                if length > 16384:
                    raise ValueError("buffer size")
                buffers[sticky].extend(b"A" * max(0, length - len(buffers[sticky])))
    method = bytes(buffers.get("http_method", b"GET")) or b"GET"
    raw_uri, normalized_uri = bytes(buffers.get("http_raw_uri", b"")), bytes(buffers.get("http_uri", b""))
    # Preserve explicit raw content: normalized conditions may use nocase or
    # other inspector normalization, so substring equality cannot validate it.
    uri = raw_uri or normalized_uri or b"/"
    if not uri.startswith((b"/", b"http://", b"https://")):
        uri = b"/" + uri
    # A space can only occur encoded in a request target. The record keeps the raw target.
    uri = uri.replace(b" ", b"%20")
    # Raw and normalized URI buffers describe the same request target. Apply
    # their bounds to the completed target, never to a separate padding buffer.
    bounds = []
    for buffer, constraints in lengths.items():
        for value in constraints:
            match = re.fullmatch(r"\s*(<=|>=|<|>|=)?\s*(\d+)\s*", value)
            if not match:
                raise ValueError("unsupported URI length")
            operator, size = match[1] or "=", int(match[2])
            low = size + int(operator == ">") if operator in ("=", ">", ">=") else 0
            high = size - int(operator == "<") if operator in ("=", "<", "<=") else 16384
            bounds.append((buffer, low, high))
    for buffer, low, _ in bounds:
        current = uri if buffer == "http_raw_uri" else urllib.parse.unquote_to_bytes(uri)
        if low > 16384:
            raise ValueError("URI size")
        uri += b"A" * max(0, low - len(current))
    for buffer, low, high in bounds:
        current = uri if buffer == "http_raw_uri" else urllib.parse.unquote_to_bytes(uri)
        if not low <= len(current) <= high:
            raise ValueError("incompatible URI length")
    body = bytes(buffers.get("http_client_body", buffers.get("file_data", b"")))
    if body and not response and "http_method" not in buffers:
        method = b"POST"
    request_body, response_body = (b"", body) if response else (body, b"")
    headers, wire_headers = [], {}
    mapping = {"http_cookie": "Cookie", "http_raw_cookie": "Cookie"}
    for key, data in buffers.items():
        if key.startswith("http_header:field "):
            name = key.split(" ", 1)[1].encode("ascii")
            headers.append((name, bytes(data)))
        elif key in mapping:
            headers.append((mapping[key].encode(), bytes(data)))
        elif key == "http_header" and data:
            for header in bytes(data).strip(b"\r\n").split(b"\r\n"):
                name, colon, value = header.partition(b":")
                if colon and HEADER_TOKEN.fullmatch(name):
                    wire_headers[name] = header
                    headers.append((name, value.lstrip()))
                elif not colon and header.lower().startswith(b"x-") and HEADER_TOKEN.fullmatch(header):
                    headers.append((header, b""))
                else:
                    headers.append((None, header))
    # Reserve explicit headers before assigning value witnesses, even when a
    # later sticky buffer supplies them. Unknown fields lose values in Http.
    used = {name.lower() for name, _ in headers if name is not None}
    for index, (name, value) in enumerate(headers):
        if name is not None:
            continue
        for candidate in VALUE_HEADERS:
            if candidate.lower() in used:
                continue
            line = candidate.lower() + b": " + value.lower()
            if any(negative in (line if buffer == "http_header" else value.lower())
                   for buffer, negative in negative_headers
                   if buffer == "http_header" or buffer == "http_header:field " + candidate.decode().lower()):
                continue
            headers[index] = (candidate, value)
            used.add(candidate.lower())
            break
        else:
            raise ValueError("no representable HTTP header for value witness")
    if not any(name.lower() == b"host" for name, _ in headers):
        headers.insert(0, (b"Host", b"probe.invalid"))
    if not response and "file_data" in buffers:
        for index, (name, content_type) in enumerate(headers):
            if name.lower() != b"content-type" or b"multipart/" not in content_type:
                continue
            found = re.search(rb'boundary=(?:"([^"]+)"|([^; ]+))', content_type)
            boundary = (found[1] or found[2]) if found else b"rulec-probe-boundary"
            if not found:
                headers[index] = (name, content_type + b"; boundary=" + boundary)
                if name in wire_headers:
                    wire_headers[name] += b"; boundary=" + boundary
            request_body = b"--" + boundary + b'\r\nContent-Disposition: form-data; name="file"; filename="probe.bin"\r\nContent-Type: application/octet-stream\r\n\r\n' + bytes(buffers["file_data"]) + b"\r\n--" + boundary + b"--\r\n"
            break
    if request_body:
        headers.append((b"Content-Length", str(len(request_body)).encode()))
    if not any(name.lower() == b"connection" for name, _ in headers) and not any(value in (b"close" if buffer.endswith("field connection") else b"connection: close") for buffer, value in negative_headers if buffer in ("http_header", "http_header:field connection")):
        headers.append((b"Connection", b"close"))
    code = bytes(buffers.get("http_stat_code", b"200")) or b"200"
    message = bytes(buffers.get("http_stat_msg", b"OK")) or b"OK"
    if not code.isdigit() or len(code) != 3 or any(c in method + uri + code + message for c in (10, 13)):
        raise ValueError("invalid HTTP witness")
    request = method + b" " + uri + b" HTTP/1.1\r\n" + b"".join(wire_headers.get(k, k + b": " + v) + b"\r\n" for k, v in headers) + b"\r\n" + request_body
    reply = b"HTTP/1.1 " + code + b" " + message + b"\r\nContent-Length: " + str(len(response_body)).encode() + b"\r\nConnection: close\r\n\r\n" + response_body
    return {"client": client, "server": server, "client_port": client_port, "server_port": server_port, "request": request, "response": reply, "method": method, "uri": uri, "code": int(code), "message": message, "headers": headers, "request_body": request_body, "response_body": response_body, "response_rule": response}


def record(probe):
    # All record columns are present. No body, header or target is truncated.
    names = [name.lower() for name, _ in probe["headers"]]
    if len(names) != len(set(names)):
        raise ValueError("duplicate HTTP header cannot be represented")
    texts = "method host uri referer version user_agent status_msg username password cookie content_encoding content_type cache_control state accept connection accept_encoding accept_language pragma".split()
    data = {k: "" for k in texts}
    data.update({k: 0 for k in "orig_port resp_port proto start_time duration orig_pkts resp_pkts orig_l2_bytes resp_l2_bytes request_len response_len status_code omitted_files".split()})
    data.update({k: [] for k in ("filenames", "mime_types", "body", "request_header_names", "file_sha256")})
    data.update(orig_addr=probe["client"], resp_addr=probe["server"], orig_port=probe["client_port"], resp_port=probe["server_port"], proto=6, version="1.1", status_code=probe["code"], method=probe["method"].decode("utf8"), uri=probe["uri"].decode("utf8"), status_msg=probe["message"].decode("utf8"), request_len=len(probe["request_body"]), response_len=len(probe["response_body"]), body=list(probe["response_body"] if probe["response_rule"] else probe["request_body"]), origin={"input_port": "", "channel_vlan": None, "vlan": None})
    for name, value in probe["headers"]:
        name = name.decode("ascii")
        data["request_header_names"].append(name)
        if name.lower() in HEADERS:
            data[HEADERS[name.lower()]] = value.decode("utf8")
    return data


def multipart_file(probe):
    content_type = next((v for k, v in probe["headers"] if k.lower() == b"content-type"), b"")
    match = re.search(rb'boundary=(?:"([^"]+)"|([^; ]+))', content_type)
    if b"multipart/" not in content_type or not match:
        return None
    boundary = match[1] or match[2]
    files = []
    for part in probe["request_body"].split(b"--" + boundary):
        head, sep, body = part.partition(b"\r\n\r\n")
        if sep and b"filename=" in head:
            files.append(body.removesuffix(b"\r\n"))
    return files[0] if len(files) == 1 else None


def percent_decode(value):
    # Match the pinned Snort HTTP inspector's two decoding passes, without
    # recursively decoding deeper encodings that it leaves intact.
    return urllib.parse.unquote_to_bytes(urllib.parse.unquote_to_bytes(value))


def variants(probe, data):
    """Align the record's buffers to Snort's representation and re-evaluate.

    Every subset is evaluated. A minimal successful subset supplies the marks;
    merely having special characters in a transaction never supplies a mark.
    """
    raw_body = bytes(data["body"])
    present = data["method"] == ("GET" if probe["response_rule"] else "POST")
    applicable = []
    # Body decoding can reveal escapes that are absent from compressed bytes.
    # An unchanged alignment cannot explain a pair, so consider all bodies.
    if raw_body or any(percent_decode(v) != v for _, v in probe["headers"]):
        applicable.append("percent_encoding")
    if b"+" in probe["uri"]:
        applicable.append("uri_plus")
    if (file := multipart_file(probe)) is not None and file != raw_body:
        applicable.append("multipart_file")
    if any(k.decode("ascii").lower() not in HEADERS and v for k, v in probe["headers"]):
        applicable.append("unknown_header_value")
    if any(k.lower() != b"cookie" for k, _ in probe["headers"]):
        applicable.append("trailing_header_crlf")
    if raw_body and not present:
        applicable.append("missing_record_body")
    result = []
    for size in range(1, len(applicable) + 1):
        for marks in itertools.combinations(applicable, size):
            fields = {}
            headers = []
            for name, value in probe["headers"]:
                if name.lower() == b"cookie":
                    continue
                field = HEADERS.get(name.decode("ascii").lower())
                if field is not None:
                    value = data[field].encode("utf8")
                elif "unknown_header_value" not in marks:
                    value = b""
                if "percent_encoding" in marks:
                    value = percent_decode(value)
                headers.append(name + b": " + value)
            block = b"\r\n".join(headers)
            if "trailing_header_crlf" not in marks:
                block += b"\r\n"
            if set(marks) & {"percent_encoding", "unknown_header_value", "trailing_header_crlf"}:
                fields["header_block"] = list(block)
            for name, field in HEADERS.items():
                if "percent_encoding" in marks:
                    fields[field] = list(percent_decode(data[field]))
            if "uri_plus" in marks:
                # Rust normalizes this replacement with the library's normalizer.
                fields["__uri_plus"] = list(probe["uri"].replace(b"+", b" "))
            body = bytes(data["body"])
            field = "body.response" if probe["response_rule"] else "body.request"
            present = data["method"] == ("GET" if probe["response_rule"] else "POST")
            if "multipart_file" in marks and (file := multipart_file(probe)) is not None:
                body = file
            # Body decoding belongs to the existing Rust Event projection.
            # Defer percent alignment until after that projection, so a mark
            # cannot accidentally undo unrelated chunk/compression handling.
            if present and (body != raw_body or "percent_encoding" in marks):
                fields[field] = list(body) if body else None
            if "missing_record_body" in marks:
                for side in ("request", "response"):
                    value = probe[side + "_body"]
                    if side == "request" and "multipart_file" in marks and (file := multipart_file(probe)) is not None:
                        value = file
                    fields["body." + side] = list(value) if value else None
            result.append({"marks": list(marks), "fields": fields})
    return result


def pcap(probe):
    # Chunking preserves exact bytes and avoids oversized IP packets.
    packets = []
    client, server = probe["client"], probe["server"]
    cp, sp = probe["client_port"], probe["server_port"]
    def send(reverse, seq, ack, flags, payload=b""):
        src, dst, sport, dport = (server, client, sp, cp) if reverse else (client, server, cp, sp)
        tcp = struct.pack("!HHIIBBHHH", sport, dport, seq, ack, 5 << 4, flags, 65535, 0, 0) + payload
        packets.append(make_probes.packet(src, dst, tcp, 6))
    send(False, 1000, 0, 2)
    send(True, 2000, 1001, 18)
    send(False, 1001, 2001, 16)
    seq, ack = 1001, 2001
    for reverse, payload in [(False, probe["request"]), (True, probe["response"])]:
        for start in range(0, len(payload), 1400):
            chunk = payload[start:start + 1400]
            send(reverse, ack if reverse else seq, seq if reverse else ack, 24, chunk)
            if reverse:
                ack += len(chunk)
            else:
                seq += len(chunk)
            send(not reverse, seq if reverse else ack, ack if reverse else seq, 16)
    send(True, ack, seq, 17)
    send(False, seq, ack + 1, 17)
    send(True, ack + 1, seq + 1, 16)
    data = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for index, packet in enumerate(packets):
        data.extend(struct.pack("<IIII", 1704067200, index * 1000, len(packet), len(packet)))
        data.extend(packet)
    return bytes(data)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def prepare(work, conversion, save):
    provenance = json.loads((work / "snort-provenance.json").read_text())
    archive = work / "snort.tar.gz"
    if digest(archive) != provenance["archive"] or digest(work / "snort.bundle") != provenance["bundle"]:
        raise ValueError("provenance")
    with tarfile.open(archive, "r:gz") as tar:
        entries = [e for e in tar if e.isfile() and e.name == RULE_PATH]
        if len(entries) != 1:
            raise ValueError("archive")
        lines = tar.extractfile(entries[0]).read().splitlines(keepends=True)
    wanted = {r["sid"]: r["rev"] for r in provenance["rules"]}
    if set(wanted) != set(conversion["accepted_ids"]) or len(wanted) != sum(conversion["summary"]["accepted"].values()):
        raise ValueError("accepted identity")
    originals = {}
    for raw in lines:
        if not raw.strip() or raw.lstrip().startswith(b"#"):
            continue
        try:
            opts = options(raw.decode("latin1"))
            sid = str(int(next(v for k, v in opts if k == "sid")))
            rev = next((int(v) for k, v in opts if k == "rev"), None)
        except (ValueError, StopIteration, IndexError):
            continue
        if sid in wanted:
            if rev != wanted[sid] or sid in originals:
                raise ValueError("source identity")
            originals[sid] = raw
    if set(originals) != set(wanted):
        raise ValueError("missing accepted rule")
    # All accepted originals, unchanged, including rules without a generated probe.
    (work / "snort.rules").write_bytes(b"".join(raw if raw.endswith(b"\n") else raw + b"\n" for raw in originals.values()))
    probes, failed, filters, allowed_marks, raw_cookie_rules, file_data_rules = {}, [], set(), {}, [], []
    for sid, raw in originals.items():
        keys = {k for k, _ in options(raw.decode("latin1"))}
        allowed = set()
        if "http_uri" in keys:
            allowed.add("uri_plus")
        if "http_header" in keys:
            allowed.update(("unknown_header_value", "trailing_header_crlf"))
        if keys & {"file_data", "http_client_body"}:
            allowed.add("missing_record_body")
        if "file_data" in keys and "http_client_body" not in keys:
            allowed.add("multipart_file")
        if keys & {"http_header", "http_cookie", "http_client_body"}:
            allowed.add("percent_encoding")
        if "file_data" in keys:
            file_data_rules.append(sid)
        if "http_raw_cookie" in keys:
            raw_cookie_rules.append(sid)
        allowed_marks[sid] = allowed
        if any(k == "detection_filter" for k, _ in options(raw.decode("latin1"))):
            filters.add(sid)
        try:
            probe = synthesize(raw.decode("latin1"))
            data = record(probe)
            (work / (sid + ".pcap")).write_bytes(pcap(probe))
            probes[sid] = {"record": data, "variants": variants(probe, data)}
        except Exception:
            failed.append(sid)  # Do not publish synthesis diagnostics or input.
    save(work / "snort-records.json", {"raw_cookie_rules": raw_cookie_rules, "file_data_rules": file_data_rules, "probes": probes})
    return provenance, failed, filters, allowed_marks


def classify(rules, probes, alerts, failures, filters, allowed_marks=None):
    result, counts, mark_counts, untested = [], {"equal": 0, "snort_only": 0, "rulec_only": 0}, {}, []
    own_hits = 0
    for target in rules:
        sid = target["sid"]
        if sid not in probes or (sid not in alerts.get(sid, set()) and sid not in probes[sid]["hits"]):
            untested.append(sid)
        own_hits += int(sid in alerts.get(sid, set()))
    for rule in rules:
        sid, pairs = rule["sid"], []
        for target, probe in probes.items():
            snort_hit, rulec_hit = sid in alerts[target], sid in probe["hits"]
            if not (snort_hit or rulec_hit):
                continue
            category = "equal" if snort_hit == rulec_hit else "snort_only" if snort_hit else "rulec_only"
            marks = []
            if category == "rulec_only" and sid in filters:
                marks = ["detection_filter"]
            elif category != "equal":
                for variant in probe["variants"]:
                    if allowed_marks is not None and not set(variant["marks"]) <= allowed_marks[sid]:
                        continue
                    if (sid in variant["hits"]) == snort_hit:
                        marks = variant["marks"]
                        break
            counts[category] += 1
            for mark in marks:
                mark_counts[mark] = mark_counts.get(mark, 0) + 1
            pairs.append({"sid": target, "classification": category, "marks": marks})
        classes = sorted({p["classification"] for p in pairs if p["classification"] != "equal"}) or (["equal"] if pairs else [])
        result.append({"sid": rule["sid"], "rev": rule["rev"], "source": "snort_community", "classification": classes, "pairs": pairs, "candidate": any(p["classification"] != "equal" and not p["marks"] for p in pairs)})
    return {"status": "completed", "rules": result, "counts": counts, "marks": mark_counts, "untested": untested, "untested_count": len(untested), "generation_failed": failures, "generated_count": len(probes), "accepted_count": len(rules), "own_hits": own_hits, "candidate_count": sum(r["candidate"] for r in result), "errors": [] if own_hits * 2 >= len(rules) else ["Snort own-probe coverage below half of all accepted rules"]}


def config(path):
    # Only overrides; the GPL default configuration remains inside the image.
    path.write_text("include '/etc/snort/snort.lua'\nHOME_NET = '[" + ",".join(HOME_NET) + "]'\nEXTERNAL_NET = '!$HOME_NET'\ninclude '/etc/snort/snort_defaults.lua'\nips.variables = default_variables\nappid = nil\nfile_id = nil\n" + "event_queue = { max_queue = 100000, log = 100000 }\nsearch_engine.max_queue_events = 100\nalert_json = { file = true, fields = 'sid rev' }\n" + "assert(ips.variables.nets.HOME_NET == HOME_NET)\nassert(ips.variables.nets.EXTERNAL_NET == EXTERNAL_NET)\nassert(ips.variables.nets.HTTP_SERVERS == HOME_NET)\n")


def run(work, output, save, execute=subprocess.run, tool=Path("target/release/examples/daily")):
    conversion = next(r for r in json.loads((output / "conversion.json").read_text()) if r["source"] == "snort_community")
    if conversion["error"]:
        report = {"status": "skipped", "reason": "Snort Community conversion failed", "errors": [], "rules": []}
        save(output / "snort-differential.json", report)
        return report
    stage, version, failed_sid = "Snort archive/rule/probe preparation failed", None, None
    try:
        provenance, failed, filters, allowed_marks = prepare(work, conversion, save)
        rule_digest = digest(work / "snort.rules")
        stage = "pinned image/package unavailable"
        def checked(command):
            child = execute(command, capture_output=True, text=True)
            if child.returncode:
                raise ValueError("child failed")
            return child.stdout + child.stderr
        # Resolve the built image to its immutable ID; every replay uses that ID.
        image = checked(["docker", "build", "--platform", "linux/amd64", "-q", "-f", str(Path(__file__).with_name("snort.Dockerfile")), str(Path(__file__).parent)]).strip()
        image = next((line for line in image.splitlines() if re.fullmatch(r"sha256:[0-9a-f]{64}", line)), "")
        if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
            raise ValueError("image identity")
        # Without DAC_OVERRIDE, container root cannot write runner-owned log dirs.
        base = ["docker", "run", "--rm", "--platform", "linux/amd64", "--network", "none", "--cap-drop=ALL", "--user", f"{os.getuid()}:{os.getgid()}", "-v", str(work.resolve()) + ":/work", image]
        stage = "Snort version mismatch"
        version_text = checked([*base, "-V"])
        match = re.search(r"Version\s+([0-9.]+)", version_text)
        version = match[1] if match else None
        if version != VERSION:
            raise ValueError("version")
        stage = "Snort configuration or rule loading failed"
        config(work / "snort.lua")
        command = [*base, "-c", "/work/snort.lua", "-R", "/work/snort.rules", "--warn-all", "--pedantic"]
        loaded = checked([*command, "-T"])
        # --pedantic turns all rule warnings into errors; also verify the exact count.
        total = re.search(r"total rules loaded:\s*(\d+)", loaded)
        if not total or int(total[1]) != len(provenance["rules"]):
            raise ValueError("partial rule load")
        stage = "Snort probe inputs unreadable"
        inputs = json.loads((work / "snort-records.json").read_text())["probes"]
        alerts = {}
        for sid in inputs:
            failed_sid = sid
            stage = "Snort replay process failed"
            log = work / ("snort-" + sid)
            log.mkdir(exist_ok=True)
            alert_path = log / "alert_json.txt"
            alert_path.unlink(missing_ok=True)
            checked([*command, "-r", "/work/" + sid + ".pcap", "-l", "/work/" + log.name, "-k", "none"])
            stage = "Snort alert output missing"
            if not alert_path.is_file():
                raise ValueError("no results")
            stage = "Snort alert output invalid"
            items = [json.loads(line) for line in alert_path.read_text().splitlines() if line.strip()]
            known = {r["sid"]: r["rev"] for r in provenance["rules"]}
            stage = "Snort alert rule identity mismatch"
            if any(str(a["sid"]) not in known or a["rev"] != (known[str(a["sid"])] or 0) for a in items):
                raise ValueError("unexpected rule")
            alerts[sid] = {str(a["sid"]) for a in items}
        failed_sid = None
        stage = "rulec comparison or provenance failed"
        checked([str(tool), "snort-match", str(work)])
        comparison = json.loads((work / "snort-rulec.json").read_text())
        for field in ("bundle", "home_net", "external_net", "rules"):
            if comparison[field] != provenance[field]:
                raise ValueError("provenance disagreement")
        if provenance["home_net"] != HOME_NET or provenance["external_net"] != EXTERNAL_NET or digest(work / "snort.tar.gz") != provenance["archive"] or digest(work / "snort.bundle") != provenance["bundle"]:
            raise ValueError("changed inputs")
        if digest(work / "snort.rules") != rule_digest:
            raise ValueError("changed reference rules")
        if set(comparison["probes"]) != set(inputs):
            raise ValueError("probe disagreement")
        report = classify(provenance["rules"], comparison["probes"], alerts, failed, filters, allowed_marks)
        report["snort_version"] = version
    except Exception:
        # Deliberately do not serialize exceptions, stdout or stderr, even on failure.
        report = {"status": "failed", "reason": stage, "errors": [stage], "snort_version": version, "rules": []}
        if failed_sid is not None:
            report["sid"] = failed_sid
    save(output / "snort-differential.json", report)
    return report

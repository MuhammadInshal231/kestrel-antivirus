import io
import json
import os
import shutil
import socket
import struct
import subprocess
import time
import zipfile
import zlib

import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
SCAN_BIN = os.path.join(ROOT, "engine", "kestrel-scan")
WORKER_BIN = os.path.join(ROOT, "engine", "kestrel-scanworker")
ENGINE_BIN = os.path.join(ROOT, "engine", "kestrel-engine")
DB_PATH = os.path.join(ROOT, "rules", "signatures.db")
RULES_DIR = os.path.join(ROOT, "rules", "yara")

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def make_minimal_elf() -> bytes:
    buf = bytearray(64)
    buf[0:4] = b"\x7fELF"
    buf[4] = 2
    buf[5] = 1
    buf[6] = 1
    struct.pack_into("<HHI", buf, 16, 2, 62, 1)
    return bytes(buf)


def png_chunk(ctype: bytes, payload: bytes) -> bytes:
    crc = zlib.crc32(ctype + payload) & 0xFFFFFFFF
    return struct.pack(">I", len(payload)) + ctype + payload + struct.pack(">I", crc)


def make_png(width=4, height=4, extra_chunks=b"") -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + b"\x11\x22\x33" * width for _ in range(height))
    idat = zlib.compress(raw_scanlines)
    return b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", ihdr) + extra_chunks + png_chunk(b"IDAT", idat) + png_chunk(b"IEND", b"")


def make_jpeg(extra_segments=b"") -> bytes:
    return b"\xff\xd8\xff\xe0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00" + extra_segments + b"\xff\xda\x00\x08\x01\x01\x00\x00\x3f\x00\xaa\x00\x55\xff\xd9"


def make_gif() -> bytes:
    return b"GIF89a\x01\x00\x01\x00\x00\x00\x00\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02\x44\x01\x00;"


def make_webp(extra_chunks=b"") -> bytes:
    vp8 = b"VP8 \x04\x00\x00\x00\x00\x00\x00\x00"
    body = b"WEBP" + vp8 + extra_chunks
    return b"RIFF" + struct.pack("<I", len(body)) + body


def make_pdf_simple(objs: list[str], extra_tail: bytes = b"") -> bytes:
    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for idx, body in enumerate(objs, 1):
        offsets.append(len(out))
        out.extend(f"{idx} 0 obj\n{body}\nendobj\n".encode("latin1"))
    xref_off = len(out)
    out.extend(f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode("latin1"))
    for off in offsets:
        out.extend(f"{off:010d} 00000 n \n".encode("latin1"))
    out.extend(f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\nstartxref\n{xref_off}\n%%EOF\n".encode("latin1"))
    out.extend(extra_tail)
    return bytes(out)


def scan_via_worker(path: str) -> dict:
    res = subprocess.run([WORKER_BIN, path, DB_PATH, RULES_DIR], capture_output=True, text=True, timeout=15)
    assert res.returncode in (0, 2), res.stderr
    return json.loads(res.stdout)


def test_docmedia_detections(tmp_path):
    elf = make_minimal_elf()
    cases = []

    # Images + appended EICAR / ELF
    for name, base in [
        ("a.png", make_png()),
        ("b.jpg", make_jpeg()),
        ("c.gif", make_gif()),
        ("d.webp", make_webp()),
    ]:
        p1 = tmp_path / f"eicar_{name}"
        p1.write_bytes(base + EICAR)
        cases.append((p1, "IMAGE_EOF_PAYLOAD", "MALICIOUS"))

        p2 = tmp_path / f"elf_{name}"
        p2.write_bytes(base + elf)
        cases.append((p2, "IMAGE_EOF_PAYLOAD", "MALICIOUS"))

    # PNG tEXt and JPEG COM with base64 command / YARA payload
    import base64
    b64_cmd = base64.b64encode(b"powershell -EncodedCommand SQBFAFgA").decode()
    p_txt = tmp_path / "meta.png"
    p_txt.write_bytes(make_png(extra_chunks=png_chunk(b"tEXt", b"Comment\x00" + b64_cmd.encode())))
    cases.append((p_txt, "IMAGE_METADATA_PAYLOAD", "ANY"))

    com_payload = b"CMD:" + b64_cmd.encode()
    p_com = tmp_path / "meta.jpg"
    p_com.write_bytes(make_jpeg(extra_segments=b"\xff\xfe" + struct.pack(">H", len(com_payload) + 2) + com_payload))
    cases.append((p_com, "IMAGE_METADATA_PAYLOAD", "ANY"))

    # PDF OpenAction + JS variants (plain, hex-escaped, ObjStm, incremental update)
    p_pdf1 = tmp_path / "js_plain.pdf"
    p_pdf1.write_bytes(make_pdf_simple(["<< /Type /Catalog /OpenAction << /S /JavaScript /JS (app.alert('hi')) >> >>"]))
    cases.append((p_pdf1, "PDF_AUTO_LAUNCH_JS", "SUSPICIOUS"))

    p_pdf2 = tmp_path / "js_hex.pdf"
    p_pdf2.write_bytes(make_pdf_simple(["<< /Type /Catalog /OpenAction << /S /J#61vaScript /JS (app.alert('hi')) >> >>"]))
    cases.append((p_pdf2, "PDF_OBFUSCATED_NAMES", "MALICIOUS"))

    objstm_raw = b"1 0 << /OpenAction << /S /JS /JS (app.alert(1)) >> >>"
    objstm_comp = zlib.compress(objstm_raw)
    p_pdf3 = tmp_path / "js_objstm.pdf"
    p_pdf3.write_bytes(
        b"%PDF-1.5\n1 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length "
        + str(len(objstm_comp)).encode()
        + b" >>\nstream\n" + objstm_comp + b"\nendstream\nendobj\n%%EOF\n"
    )
    cases.append((p_pdf3, "PDF_AUTO_LAUNCH_JS", "SUSPICIOUS"))

    p_pdf4 = tmp_path / "js_inc.pdf"
    p_pdf4.write_bytes(make_pdf_simple(["<< /Type /Catalog >>"], extra_tail=b"\n2 0 obj\n<< /OpenAction << /S /JS /JS (app.alert(2)) >> >>\nendobj\n%%EOF\n"))
    cases.append((p_pdf4, "PDF_AUTO_LAUNCH_JS", "SUSPICIOUS"))

    # PDF Launch & Embedded EICAR
    p_launch = tmp_path / "launch.pdf"
    p_launch.write_bytes(make_pdf_simple(["<< /Type /Catalog /OpenAction << /S /Launch /F (cmd.exe) >> >>"]))
    cases.append((p_launch, "PDF_LAUNCH_ACTION", "SUSPICIOUS"))

    p_emb = tmp_path / "emb.pdf"
    p_emb.write_bytes(
        b"%PDF-1.4\n1 0 obj\n<< /Type /EmbeddedFile /Length "
        + str(len(EICAR)).encode()
        + b" >>\nstream\n" + EICAR + b"\nendstream\nendobj\n%%EOF\n"
    )
    cases.append((p_emb, "PDF_EMBEDDED_EXEC", "MALICIOUS"))

    # DOCX with vbaProject.bin + remote attachedTemplate
    p_docx = tmp_path / "mal.docx"
    with zipfile.ZipFile(p_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/vbaProject.bin", b"AutoOpen Shell")
        zf.writestr("word/_rels/settings.xml.rels", '<Relationships><Relationship Type="attachedTemplate" Target="http://example.invalid/t.dotm" TargetMode="External"/></Relationships>')
    cases.append((p_docx, "OFFICE_REMOTE_TEMPLATE", "MALICIOUS"))

    # Legacy OLE2 with VBA storage + AutoOpen + Shell
    ole = bytearray(1536)
    ole[0:8] = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"
    struct.pack_into("<H", ole, 30, 9)
    struct.pack_into("<I", ole, 48, 0)
    struct.pack_into("<I", ole, 76, 1)
    for i in range(1, 109):
        struct.pack_into("<I", ole, 76 + i * 4, 0xFFFFFFFF)
    struct.pack_into("<I", ole, 512 + 512, 0xFFFFFFFE)
    # Dir entry 0 named "VBA"
    vba_utf16 = "VBA".encode("utf-16-le")
    ole[512:512 + len(vba_utf16)] = vba_utf16
    struct.pack_into("<H", ole, 512 + 64, len(vba_utf16) + 2)
    ole[1024:1024 + 16] = b"AutoOpen Shell(1"
    p_doc = tmp_path / "mal.doc"
    p_doc.write_bytes(bytes(ole))
    cases.append((p_doc, "OFFICE_AUTOEXEC_MACRO", "SUSPICIOUS"))

    # RTF with \objdata and Equation CLSID
    p_rtf = tmp_path / "eq.rtf"
    p_rtf.write_text("{\\rtf1{\\object\\objocx{\\*\\objclass Equation.3}{\\*\\objdata d0cf11e0a1b11ae1}{0002CE02-0000-0000-C000-000000000046}}}")
    cases.append((p_rtf, "RTF_EQUATION_EXPLOIT_CLSID", "MALICIOUS"))

    # SVG with <script>
    p_svg = tmp_path / "xss.svg"
    p_svg.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>')
    cases.append((p_svg, "SVG_SCRIPT", "SUSPICIOUS"))

    # ZIP with ../ traversal
    p_zip_slip = tmp_path / "slip.zip"
    with zipfile.ZipFile(p_zip_slip, "w") as zf:
        zf.writestr("../../evil.txt", b"hello")
    cases.append((p_zip_slip, "ARCHIVE_PATH_TRAVERSAL", "SUSPICIOUS"))

    # Zip bomb (small compressed, huge expansion)
    p_zbomb = tmp_path / "bomb.zip"
    with zipfile.ZipFile(p_zbomb, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("zeros.bin", b"\x00" * (2 * 1024 * 1024))
    cases.append((p_zbomb, "ARCHIVE_BOMB", "SUSPICIOUS"))

    # PNG dimension bomb
    p_pbomb = tmp_path / "dimbomb.png"
    bad_ihdr = struct.pack(">IIBBBBB", 50000, 50000, 8, 6, 0, 0, 0)
    p_pbomb.write_bytes(b"\x89PNG\r\n\x1a\n" + png_chunk(b"IHDR", bad_ihdr) + png_chunk(b"IEND", b""))
    cases.append((p_pbomb, "DECOMPRESSION_BOMB", "SUSPICIOUS"))

    # RTLO U+202E filename & double extension & ELF disguised as photo.jpg
    p_rtlo = tmp_path / "invoice\u202egnp.exe"
    p_rtlo.write_bytes(b"hello")
    cases.append((p_rtlo, "EXTENSION_SPOOF_RTLO", "SUSPICIOUS"))

    p_dbl = tmp_path / "report.pdf.sh"
    p_dbl.write_bytes(b"#!/bin/sh\necho hi\n")
    cases.append((p_dbl, "DOUBLE_EXTENSION_EXEC", "SUSPICIOUS"))

    p_disg = tmp_path / "photo.jpg"
    p_disg.write_bytes(elf)
    cases.append((p_disg, "EXEC_DISGUISED_AS_DOC", "SUSPICIOUS"))

    # Polyglot: valid PNG + valid ZIP appended
    zbuf = io.BytesIO()
    with zipfile.ZipFile(zbuf, "w") as zf:
        zf.writestr("inner.txt", b"ok")
    p_poly = tmp_path / "poly.png"
    p_poly.write_bytes(make_png() + zbuf.getvalue())
    cases.append((p_poly, "POLYGLOT_DETECTED", "SUSPICIOUS"))

    for path, expected_tag, min_verdict in cases:
        out = scan_via_worker(str(path))
        assert expected_tag in out["details"], f"{path.name}: expected {expected_tag}, got {out}"
        if min_verdict == "MALICIOUS":
            assert out["verdict"] == "MALICIOUS", f"{path.name}: expected MALICIOUS, got {out}"
        elif min_verdict == "SUSPICIOUS":
            assert out["verdict"] in ("SUSPICIOUS", "MALICIOUS"), f"{path.name}: got {out}"


def test_benign_corpus_and_tricky_clean(tmp_path):
    # 1. Tricky benign samples (must stay Safe / CLEAN)
    tricky = []
    # Motion-photo JPEG with MPF trailer
    p_mpf = tmp_path / "motion.jpg"
    p_mpf.write_bytes(make_jpeg() + b"MPF\x00" + b"\x12\x34" * 200)
    tricky.append(p_mpf)

    # PDF with standalone form JS (15 pts < 40)
    p_form = tmp_path / "form_js.pdf"
    p_form.write_bytes(make_pdf_simple(["<< /Type /Catalog /AcroForm << /JS (calc()) >> >>"]))
    tricky.append(p_form)

    # PDF with many /URI links + JBIG2Decode
    p_uri = tmp_path / "scanned_links.pdf"
    p_uri.write_bytes(make_pdf_simple(["<< /URI (https://example.com) /Filter /JBIG2Decode >>"]))
    tricky.append(p_uri)

    # DOCX with normal external hyperlink
    p_ok_docx = tmp_path / "normal.docx"
    with zipfile.ZipFile(p_ok_docx, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
        zf.writestr("word/_rels/document.xml.rels", '<Relationships><Relationship Type="hyperlink" Target="https://example.com" TargetMode="External"/></Relationships>')
    tricky.append(p_ok_docx)

    # ZIP of normal files
    p_ok_zip = tmp_path / "normal.zip"
    with zipfile.ZipFile(p_ok_zip, "w") as zf:
        zf.writestr("readme.txt", b"normal text content")
    tricky.append(p_ok_zip)

    # PNG with large legitimate text chunk
    p_ok_png = tmp_path / "bigtext.png"
    p_ok_png.write_bytes(make_png(extra_chunks=png_chunk(b"tEXt", b"Description\x00" + b"Hello world. " * 200)))
    tricky.append(p_ok_png)

    for p in tricky:
        out = scan_via_worker(str(p))
        assert out["verdict"] in ("CLEAN", "LOW_RISK (findings)"), f"False positive on tricky benign {p.name}: {out}"

    # 2. 200+ real clean files from /usr/share + generated clean docs
    real_files = []
    for search_dir in ["/usr/share/pixmaps", "/usr/share/icons/hicolor/48x48", "/usr/share/doc"]:
        if not os.path.isdir(search_dir):
            continue
        for root, _, files in os.walk(search_dir):
            for fn in files:
                if fn.lower().endswith((".png", ".jpg", ".svg", ".pdf", ".txt", ".gz")):
                    real_files.append(os.path.join(root, fn))
                    if len(real_files) >= 160:
                        break
            if len(real_files) >= 160:
                break

    gen_dir = tmp_path / "gen_clean"
    gen_dir.mkdir()
    while len(real_files) < 205:
        idx = len(real_files)
        gp = gen_dir / f"clean_{idx}.png"
        gp.write_bytes(make_png())
        real_files.append(str(gp))

    t0 = time.monotonic()
    res = subprocess.run([SCAN_BIN, "-d", DB_PATH, "--json", str(gen_dir)], capture_output=True, text=True, timeout=60)
    assert res.returncode == 0
    # Scan real_files sample batch via kestrel-scan
    batch_dir = tmp_path / "real_batch"
    batch_dir.mkdir()
    total_bytes = 0
    for i, rf in enumerate(real_files[:200]):
        dst = batch_dir / f"{i}_{os.path.basename(rf)}"
        try:
            shutil.copy(rf, dst)
            total_bytes += os.path.getsize(dst)
        except OSError:
            pass

    t1 = time.monotonic()
    res2 = subprocess.run([SCAN_BIN, "-d", DB_PATH, "--json", str(batch_dir)], capture_output=True, text=True, timeout=120)
    dt = time.monotonic() - t1
    assert res2.returncode == 0
    fps = []
    for line in res2.stdout.splitlines():
        line = line.strip()
        if line.startswith("{") and '"verdict"' in line:
            obj = json.loads(line)
            if obj.get("verdict") != "CLEAN":
                fps.append(obj)
    assert len(fps) == 0, f"False positives on clean corpus: {fps}"
    mb_s = (total_bytes / (1024 * 1024)) / max(dt, 0.001)
    print(f"\nClean corpus: 200 files, 0 false positives, {200/max(dt,0.001):.1f} files/s, {mb_s:.2f} MB/s")


def test_truncation_safety_and_sanitization(tmp_path):
    samples = [make_png(), make_jpeg(), make_gif(), make_webp(), make_pdf_simple(["<< /Type /Catalog >>"])]
    for idx, s in enumerate(samples):
        for cut in [1, 4, 8, 12, len(s) // 2, len(s) - 1]:
            p = tmp_path / f"trunc_{idx}_{cut}.bin"
            p.write_bytes(s[:cut])
            out = scan_via_worker(str(p))
            assert out["verdict"] in ("CLEAN", "LOW_RISK (findings)", "SUSPICIOUS", "MALICIOUS")

    # Verify \u202e sanitization in scanworker JSON
    p_rtlo = tmp_path / "doc\u202egnp.exe"
    p_rtlo.write_bytes(b"hello")
    out = scan_via_worker(str(p_rtlo))
    assert "\\u202e" in out["details"]


def test_seccomp_still_kills_socket_and_exec():
    r1 = subprocess.run([WORKER_BIN, "--test-socket"], capture_output=True)
    assert r1.returncode != 0 and b"SOCKET_SURVIVED" not in r1.stdout
    r2 = subprocess.run([WORKER_BIN, "--test-exec"], capture_output=True)
    assert r2.returncode != 0 and b"EXEC_SURVIVED" not in r2.stdout

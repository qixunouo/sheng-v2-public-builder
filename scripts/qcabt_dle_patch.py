import re
PROFILE = "macos-27.3-26C5035r"
STAGE1 = "stage1-1t-12g"
STAGE2 = "stage2-1t-16g"
def qcabt_native_macos27_dle_patch(text):
    """Skip LE_READY_WAIT_FOR_LENGTH in macOS 27.3 bluetoothd when EDL stays at default 27/328."""
    const_line = (
        "LE_WAIT_FOR_LENGTH_CHECK = 0x10023a6cc  "
        "# ldr w8, [x19, #0x88]; cmp w8, #1; b.ne 0x10023a76c (LE_READY_WAIT_FOR_LENGTH)"
    )
    vr_scope = re.compile(
        r"(?ms)^([ \t]+)def vendor_routing\(self\):[ \t]*\r?\n.*?(?=^(?!\1[ \t]|\r?$)|\Z)"
    )
    vr_matches = list(vr_scope.finditer(text))
    if len(vr_matches) != 1:
        raise ValueError("missing or ambiguous QcaBluetooth native_macos27.py vendor_routing block")
    vr_match = vr_matches[0]
    vr_body = vr_match.group(0)
    outside = text[:vr_match.start()] + text[vr_match.end():]

    put_call = "self.put(THIRD_PARTY_LE_EVENT_MASK, [THIRD_PARTY_LE_EVENT_MASK_VALUE, 0], [0x1f, 0])"
    put_pattern = re.compile(rf"(?m)^([ \t]*){re.escape(put_call)}[ \t]*(\r?\n|\Z)")
    put_matches = list(put_pattern.finditer(vr_body))
    if len(put_matches) != 1:
        raise ValueError("missing or ambiguous QcaBluetooth native_macos27.py vendor_routing anchor")
    indent = put_matches[0].group(1)
    put_eol = put_matches[0].group(2)
    nl = "\r\n" if "\r\n" in put_eol else ("\r\n" if "\r\n" in text else "\n")
    injected_block = nl.join([
        f"{indent}# Standard BLE 5.x controllers (WCN7850) obey Core Spec 5.x 7.7.65.7 and do not emit",
        f"{indent}# LE Data Length Change when negotiated lengths remain at default 27/328 (e.g. Telink/Rapoo",
        f"{indent}# BLE 5.0 mice such as MT760). NOP the branch into LE_READY_WAIT_FOR_LENGTH so the link",
        f"{indent}# reaches LE_READY_IDLE while preserving 2M PHY wait and dynamic DataLengthChanged updates.",
        f"{indent}if self.here(LE_WAIT_FOR_LENGTH_CHECK, 3) != [0xb9408a68, 0x7100051f, 0x540004c1]:",
        f"{indent}    raise ValueError('LE_READY_WAIT_FOR_LENGTH check differs')",
        f"{indent}self.put(LE_WAIT_FOR_LENGTH_CHECK + 8, [0xd503201f], [0x540004c1])",
    ])

    const_matches = list(re.finditer(rf"(?m)^{re.escape(const_line)}\r?$", outside))
    block_pattern = re.compile(
        rf"(?m)^{re.escape(indent)}{re.escape(put_call)}[ \t]*\r?\n"
        + r"\r?\n".join(re.escape(line) for line in injected_block.split(nl))
        + r"[ \t]*(?:\r?\n|\Z)"
    )
    block_matches = list(block_pattern.finditer(vr_body))
    dle_var_hits = text.count("LE_WAIT_FOR_LENGTH_CHECK")
    dle_msg_hits = text.count("LE_READY_WAIT_FOR_LENGTH check differs")
    dle_put_hits = text.count("self.put(LE_WAIT_FOR_LENGTH_CHECK + 8, [0xd503201f], [0x540004c1])")
    if (
        len(const_matches) == 1
        and len(block_matches) == 1
        and dle_var_hits == 3
        and dle_msg_hits == 1
        and dle_put_hits == 1
    ):
        return text
    if dle_var_hits > 0 or dle_msg_hits > 0 or dle_put_hits > 0:
        raise ValueError("partial or duplicate QcaBluetooth native_macos27.py DLE patch")

    const_anchor = r"(?m)^(THIRD_PARTY_LE_EVENT_MASK_VALUE = 0x0086fa7f[ \t]*)(\r?\n|\Z)"
    const_hits = list(re.finditer(const_anchor, outside))
    if len(const_hits) != 1:
        raise ValueError("missing or ambiguous QcaBluetooth native_macos27.py constant anchor")
    c_nl = const_hits[0].group(2) if const_hits[0].group(2) else ("\r\n" if "\r\n" in text else "\n")
    insertion = f"{injected_block}{nl}" if put_eol else f"{nl}{injected_block}"
    patched_vr = (
        vr_body[:put_matches[0].end()]
        + insertion
        + vr_body[put_matches[0].end():]
    )
    result = text[:vr_match.start()] + patched_vr + text[vr_match.end():]
    result, count = re.subn(const_anchor, lambda m: f"{m[1]}{c_nl}{const_line}{m[2]}", result)
    if count != 1:
        raise ValueError("missing or ambiguous QcaBluetooth native_macos27.py constant anchor")
    return result



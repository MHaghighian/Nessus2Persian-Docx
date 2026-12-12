#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Fast parallel vulnerability translator with persistent JSON cache."""

import json
import os
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Dict, Optional

from vuln_list import vulns_rus

DEFAULT_CACHE_PATH = Path(__file__).resolve().parent / "translations_cache.json"
_PERSIAN_RE = re.compile(r"[\u0600-\u06FF]")


def _has_persian(text: str) -> bool:
    return bool(text and _PERSIAN_RE.search(text))


def _load_cache(cache_path: Path) -> Dict[str, dict]:
    if not cache_path.exists():
        return {}
    try:
        data = json.loads(cache_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_cache(cache_path: Path, cache: Dict[str, dict]) -> None:
    tmp_path = cache_path.with_suffix(".tmp")
    tmp_path.write_text(
        json.dumps(cache, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    tmp_path.replace(cache_path)


def _chunk_text(text: str, max_chars: int = 1800) -> list:
    if len(text) <= max_chars:
        return [text]
    chunks = []
    current = []
    current_len = 0
    for para in text.split("\n"):
        if current_len + len(para) + 1 > max_chars and current:
            chunks.append("\n".join(current))
            current = [para]
            current_len = len(para)
        else:
            current.append(para)
            current_len += len(para) + 1
    if current:
        chunks.append("\n".join(current))
    return chunks


def _translate_google_text(text: str, timeout: float = 6.0) -> Optional[str]:
    if not text or not text.strip():
        return text
    if _has_persian(text):
        return text

    translated_parts = []
    for chunk in _chunk_text(text):
        params = urllib.parse.urlencode({
            "client": "gtx",
            "sl": "en",
            "tl": "fa",
            "dt": "t",
            "q": chunk,
        })
        url = f"https://translate.googleapis.com/translate_a/single?{params}"
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "Mozilla/5.0"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                payload = json.loads(resp.read().decode("utf-8"))
            if isinstance(payload, list) and payload and isinstance(payload[0], list):
                part = "".join(seg[0] for seg in payload[0] if seg and seg[0])
                translated_parts.append(part)
            else:
                return None
        except Exception:
            return None
    return "\n".join(translated_parts) if translated_parts else None


def _translate_with_gemini(plugin_name: str, description: str, solution: str, api_key: str, timeout: float = 12.0) -> Optional[dict]:
    prompt = (
        "Translate the following Nessus vulnerability fields to accurate, natural Persian "
        "using standard cybersecurity terminology. Keep CVE IDs, product names, versions, "
        "URLs, registry paths, and commands in English. Return ONLY valid JSON with keys "
        '"pluginName", "description", "solution".\n\n'
        + json.dumps(
            {
                "pluginName": plugin_name,
                "description": description,
                "solution": solution,
            },
            ensure_ascii=False,
        )
    )
    model = os.environ.get("GEMINI_TRANSLATE_MODEL", "gemini-2.5-flash")
    url = (
        f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent"
        f"?key={urllib.parse.quote(api_key)}"
    )
    body = json.dumps({
        "contents": [{"parts": [{"text": prompt}]}],
        "generationConfig": {"responseMimeType": "application/json", "temperature": 0.1},
    }).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = data["candidates"][0]["content"]["parts"][0]["text"]
        parsed = json.loads(text)
        if all(k in parsed for k in ("pluginName", "description", "solution")):
            return {
                "pluginName": str(parsed["pluginName"]).strip(),
                "description": str(parsed["description"]).strip(),
                "solution": str(parsed["solution"]).strip(),
            }
    except Exception:
        return None
    return None


def translate_single_vuln(vuln: dict, timeout: float = 6.0) -> Optional[dict]:
    """Translate a single vulnerability's pluginName, description, and solution to Persian."""
    name = str(vuln.get("pluginName", "") or "").strip()
    desc = str(vuln.get("description", "") or "").strip()
    sol = str(vuln.get("solution", "") or "").strip()

    if not name and not desc and not sol:
        return None

    api_key = os.environ.get("GEMINI_API_KEY", "").strip()
    if api_key:
        res = _translate_with_gemini(name, desc, sol, api_key, timeout=max(timeout, 12.0))
        if res:
            return res

    t_name = _translate_google_text(name, timeout=timeout) if name else ""
    t_desc = _translate_google_text(desc, timeout=timeout) if desc else ""
    t_sol = _translate_google_text(sol, timeout=timeout) if sol else ""

    if t_name is None and t_desc is None and t_sol is None:
        return None

    return {
        "pluginName": t_name or name,
        "description": t_desc or desc,
        "solution": t_sol or sol,
    }


def apply_translations(
    vulns: Dict[str, dict],
    auto_translate: bool = True,
    skip_info: bool = True,
    max_workers: int = 8,
    cache_path: Path = DEFAULT_CACHE_PATH,
) -> Dict[str, dict]:
    """Apply static DB + cached + optional parallel auto-translation to parsed vulns."""
    cache = _load_cache(cache_path)
    cache_lock = threading.Lock()
    pending = {}

    for plug_id, vuln in vulns.items():
        if plug_id in vulns_rus:
            entry = vulns_rus[plug_id]
            vuln["pluginName"] = entry["pluginName"]
            vuln["description"] = entry["description"]
            vuln["solution"] = entry["solution"]
            if "see_also" in entry:
                vuln["see_also"] = entry["see_also"]
            if "severity" in entry:
                vuln["severity"] = entry["severity"]
        elif plug_id in cache:
            entry = cache[plug_id]
            vuln["pluginName"] = entry.get("pluginName", vuln.get("pluginName", ""))
            vuln["description"] = entry.get("description", vuln.get("description", ""))
            vuln["solution"] = entry.get("solution", vuln.get("solution", ""))
        elif auto_translate:
            if skip_info and str(vuln.get("severity", "0")) == "0":
                continue
            pending[plug_id] = vuln

    if pending:
        print(f"🌐 Auto-translating {len(pending)} unseen plugins in parallel...")
        new_entries = 0
        with ThreadPoolExecutor(max_workers=max(1, min(max_workers, len(pending)))) as pool:
            future_map = {
                pool.submit(translate_single_vuln, v): pid
                for pid, v in pending.items()
            }
            for fut in as_completed(future_map):
                pid = future_map[fut]
                try:
                    translated = fut.result()
                except Exception:
                    translated = None
                if translated:
                    vulns[pid]["pluginName"] = translated["pluginName"]
                    vulns[pid]["description"] = translated["description"]
                    vulns[pid]["solution"] = translated["solution"]
                    with cache_lock:
                        cache[pid] = translated
                        new_entries += 1

        if new_entries:
            try:
                _save_cache(cache_path, cache)
                print(f"💾 Cached {new_entries} newly translated plugins to {cache_path.name}")
            except Exception as e:
                print(f"⚠️ Could not save translation cache: {e}")

    return vulns

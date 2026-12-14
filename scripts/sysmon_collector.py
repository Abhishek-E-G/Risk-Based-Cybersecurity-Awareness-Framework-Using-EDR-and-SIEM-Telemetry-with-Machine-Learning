#!/usr/bin/env python
"""
Lightweight Python Telemetry Collector (Mode A)
Reads Microsoft Sysmon (Microsoft-Windows-Sysmon/Operational) and Windows Security Logs
directly via pywin32 and ships normalized JSON events to the Django Telemetry Ingestion API.
"""
import argparse
import json
import logging
import os
import socket
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Dict, Any, List, Optional

import requests
from dotenv import load_dotenv

try:
    import win32evtlog
    import pywintypes
except ImportError:
    win32evtlog = None
    pywintypes = None

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] %(message)s'
)
logger = logging.getLogger('sysmon_collector')

SYSMON_CHANNEL = 'Microsoft-Windows-Sysmon/Operational'
SECURITY_CHANNEL = 'Security'

SUSPICIOUS_PROCESSES = ('powershell.exe', 'cmd.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe')
RISKY_EXTENSIONS = ('.exe', '.scr', '.bat', '.cmd', '.vbs', '.ps1', '.hta', '.iso')
IGNORED_ACCOUNTS = {'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE', 'ANONYMOUS LOGON', 'DWM-1', 'UMFD-0', 'UMFD-1'}


def load_state(state_path: Path) -> Dict[str, int]:
    if state_path.exists():
        try:
            return json.loads(state_path.read_text(encoding='utf-8'))
        except Exception:
            return {}
    return {}


def save_state(state_path: Path, state: Dict[str, int]) -> None:
    state_path.write_text(json.dumps(state, indent=2), encoding='utf-8')


def parse_event_xml(xml_str: str, channel: str) -> Optional[Dict[str, Any]]:
    """Parses a raw Windows Event XML string into the common collector event schema."""
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError:
        return None

    # Strip namespace if present
    ns = ''
    if root.tag.startswith('{'):
        ns = root.tag.split('}')[0] + '}'

    system = root.find(f'{ns}System')
    if system is None:
        return None

    event_id_el = system.find(f'{ns}EventID')
    record_id_el = system.find(f'{ns}EventRecordID')
    time_el = system.find(f'{ns}TimeCreated')
    computer_el = system.find(f'{ns}Computer')

    if event_id_el is None or record_id_el is None:
        return None

    event_id = int(event_id_el.text)
    record_id = int(record_id_el.text)
    timestamp = time_el.attrib.get('SystemTime', '') if time_el is not None else ''
    hostname = computer_el.text if computer_el is not None else socket.gethostname()

    event_data = {}
    ed_node = root.find(f'{ns}EventData')
    if ed_node is not None:
        for data_el in ed_node.findall(f'{ns}Data'):
            name = data_el.attrib.get('Name')
            if name:
                event_data[name] = data_el.text or ''

    if channel == SYSMON_CHANNEL:
        return _map_sysmon_event(event_id, record_id, timestamp, hostname, event_data)
    elif channel == SECURITY_CHANNEL:
        return _map_security_event(event_id, record_id, timestamp, hostname, event_data)
    return None


def _map_sysmon_event(
    event_id: int,
    record_id: int,
    timestamp: str,
    hostname: str,
    data: Dict[str, str]
) -> Optional[Dict[str, Any]]:
    user = data.get('User', '')
    base = {
        'source': 'sysmon',
        'source_event_id': f"sysmon_{hostname}_{record_id}",
        'sysmon_event_id': event_id,
        'endpoint': hostname,
        'user': user,
        'timestamp': timestamp,
    }

    if event_id == 1:  # Process Creation
        image = data.get('Image', '')
        cmd = data.get('CommandLine', '')
        proc_lower = os.path.basename(image).lower()
        severity = 'medium' if proc_lower in SUSPICIOUS_PROCESSES else 'info'
        base.update({
            'event_type': 'process_creation',
            'process_name': cmd or image,
            'command_line': cmd,
            'parent_process': data.get('ParentImage', ''),
            'severity': severity,
        })
        return base

    if event_id == 3:  # Network Connection
        base.update({
            'event_type': 'network_flow',
            'process_name': data.get('Image', ''),
            'source_ip': data.get('SourceIp'),
            'destination_ip': data.get('DestinationIp'),
            'severity': 'info',
        })
        return base

    if event_id == 11:  # File Create
        target_file = data.get('TargetFilename', '')
        lower_path = target_file.lower()
        is_risky = ('downloads' in lower_path or '\\temp\\' in lower_path) and lower_path.endswith(RISKY_EXTENSIONS)
        base.update({
            'event_type': 'file_creation',
            'file_path': target_file,
            'process_name': data.get('Image', ''),
            'severity': 'medium' if is_risky else 'info',
        })
        return base

    if event_id == 22:  # DNS Query
        query_name = data.get('QueryName', '')
        severity = 'high' if 'example.test' in query_name.lower() or 'malicious' in query_name.lower() else 'info'
        base.update({
            'event_type': 'url_access',
            'url': query_name,
            'process_name': data.get('Image', ''),
            'evidence_level': 'DNS_LOOKUP_OBSERVED',
            'severity': severity,
        })
        return base

    return None


def _map_security_event(
    event_id: int,
    record_id: int,
    timestamp: str,
    hostname: str,
    data: Dict[str, str]
) -> Optional[Dict[str, Any]]:
    if event_id not in (4624, 4625):
        return None

    target_user = data.get('TargetUserName', '')
    if not target_user or target_user.endswith('$') or target_user.upper() in IGNORED_ACCOUNTS:
        return None

    source_ip = data.get('IpAddress', '')
    if source_ip in ('-', '::1', ''):
        source_ip = None

    return {
        'source': 'windows_security',
        'source_event_id': f"winsec_{hostname}_{record_id}",
        'sysmon_event_id': event_id,
        'endpoint': hostname,
        'event_type': 'auth_failure' if event_id == 4625 else 'auth_success',
        'user': target_user,
        'source_ip': source_ip,
        'timestamp': timestamp,
        'severity': 'low' if event_id == 4625 else 'info',
    }


def fetch_channel_events(channel: str, last_record_id: int, max_events: int = 50) -> tuple[List[Dict[str, Any]], int]:
    """Reads new events from a Windows Event Log channel since last_record_id."""
    if win32evtlog is None:
        logger.error("pywin32 is not installed. Cannot query Windows Event Logs.")
        return [], last_record_id

    if channel == SYSMON_CHANNEL:
        xpath = f"*[System[(EventID=1 or EventID=3 or EventID=11 or EventID=22) and EventRecordID>{last_record_id}]]"
    else:
        xpath = f"*[System[(EventID=4624 or EventID=4625) and EventRecordID>{last_record_id}]]"

    collected = []
    max_seen_id = last_record_id

    try:
        query_handle = win32evtlog.EvtQuery(
            channel,
            win32evtlog.EvtQueryChannelPath | win32evtlog.EvtQueryForwardDirection,
            xpath
        )
    except Exception as e:
        err_msg = str(e)
        if 'Access is denied' in err_msg or '5' in err_msg:
            logger.warning("Access denied reading '%s' (run PowerShell as Administrator to include Security logs).", channel)
        elif '15007' in err_msg or 'not be found' in err_msg:
            logger.warning("Channel '%s' not found. Ensure Sysmon is installed on this host.", channel)
        else:
            logger.warning("Unable to query channel '%s': %s", channel, err_msg)
        return [], last_record_id

    try:
        while len(collected) < max_events:
            batch_handles = win32evtlog.EvtNext(query_handle, min(20, max_events - len(collected)))
            if not batch_handles:
                break
            for ev_handle in batch_handles:
                xml_str = win32evtlog.EvtRender(ev_handle, win32evtlog.EvtRenderEventXml)
                root = ET.fromstring(xml_str)
                ns = root.tag.split('}')[0] + '}' if root.tag.startswith('{') else ''
                rec_el = root.find(f'{ns}System/{ns}EventRecordID')
                if rec_el is not None:
                    rec_id = int(rec_el.text)
                    if rec_id > max_seen_id:
                        max_seen_id = rec_id
                parsed = parse_event_xml(xml_str, channel)
                if parsed:
                    collected.append(parsed)
    finally:
        query_handle.Close()

    return collected, max_seen_id


def send_events(api_url: str, token: str, events: List[Dict[str, Any]], dry_run: bool = False) -> bool:
    if not events:
        return True
    if dry_run:
        logger.info("[DRY RUN] Would ship %d events:\n%s", len(events), json.dumps(events[:3], indent=2))
        return True

    try:
        resp = requests.post(
            api_url,
            json={'events': events, 'correlate': True},
            headers={'X-Telemetry-Token': token, 'Content-Type': 'application/json'},
            timeout=10
        )
        if resp.status_code in (200, 201):
            data = resp.json()
            logger.info(
                "Shipped %d events -> Ingested: %s, Deduplicated: %s, Incidents Triggered: %s",
                len(events), data.get('ingested'), data.get('deduplicated'), data.get('incidents_triggered')
            )
            return True
        else:
            logger.error("Django API rejected batch (HTTP %s): %s", resp.status_code, resp.text)
            return False
    except requests.RequestException as e:
        logger.error("Failed to reach Django API at %s: %s", api_url, str(e))
        return False


def main():
    parser = argparse.ArgumentParser(description="Lightweight Sysmon & Windows Security Log Collector (Mode A)")
    parser.add_argument('--api-url', default=os.environ.get('DJANGO_TELEMETRY_API_URL', 'http://127.0.0.1:8000/telemetry/api/ingest/'))
    parser.add_argument('--token', default=os.environ.get('TELEMETRY_INGEST_TOKEN', ''))
    parser.add_argument('--interval', type=int, default=10, help='Polling interval in seconds')
    parser.add_argument('--max-events', type=int, default=50, help='Max events per channel per poll')
    parser.add_argument('--once', action='store_true', help='Run a single poll cycle and exit')
    parser.add_argument('--dry-run', action='store_true', help='Parse events without sending to Django API')
    parser.add_argument('--state-file', default=str(Path(__file__).resolve().parent / '.collector_state.json'))
    args = parser.parse_args()

    if not args.token and not args.dry_run:
        logger.error("TELEMETRY_INGEST_TOKEN is not set. Set it in .env or pass --token.")
        sys.exit(1)

    state_path = Path(args.state_file)
    state = load_state(state_path)
    logger.info("Starting Mode A Sysmon Collector -> Target API: %s", args.api_url)

    while True:
        all_events = []
        new_state = dict(state)

        for channel in (SYSMON_CHANNEL, SECURITY_CHANNEL):
            last_id = state.get(channel, 0)
            evs, max_id = fetch_channel_events(channel, last_id, max_events=args.max_events)
            all_events.extend(evs)
            new_state[channel] = max_id

        if all_events:
            if send_events(args.api_url, args.token, all_events, dry_run=args.dry_run):
                state = new_state
                if not args.dry_run:
                    save_state(state_path, state)
        else:
            # Save bookmark advancement even if filtered events were skipped
            if new_state != state and not args.dry_run:
                state = new_state
                save_state(state_path, state)
            logger.debug("No new relevant telemetry events.")

        if args.once:
            break
        time.sleep(args.interval)


if __name__ == '__main__':
    main()


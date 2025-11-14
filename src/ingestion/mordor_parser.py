"""
Mordor Dataset Parser for Transfer Learning
Parses Mordor APT simulation datasets and converts them to our feature format
"""
import json
import pandas as pd
import numpy as np
from pathlib import Path
from tqdm import tqdm
from datetime import datetime
import sys
sys.path.append('.')

class MordorDatasetParser:
    """Parse Mordor datasets into format compatible with our models"""

    def __init__(self, mordor_dir='data/real_datasets/mordor'):
        self.mordor_dir = Path(mordor_dir)

        # MITRE technique mapping
        self.technique_labels = {
            'T1059.001': 'PowerShell Execution',
            'T1003': 'Credential Dumping',
            'T1055': 'Process Injection',
            'T1071': 'C2 Beaconing',
            'T1053': 'Scheduled Task',
            'T1027': 'Obfuscation',
            'T1105': 'Ingress Tool Transfer',
            'T1086': 'PowerShell',
            'T1047': 'WMI',
            'T1021': 'Remote Services',
            'T1078': 'Valid Accounts',
            'T1110': 'Brute Force'
        }

    def parse_json_event(self, event):
        """
        Parse a single JSON event from Mordor dataset

        Args:
            event: JSON event dict

        Returns:
            parsed_event: Dict in our standard format
        """
        try:
            # Extract common fields (varies by event type)
            parsed = {
                'timestamp': event.get('@timestamp', event.get('timestamp', datetime.now().isoformat())),
                'event_type': event.get('event_type', event.get('winlog', {}).get('event_id', 'unknown')),
                'process_name': self._extract_process_name(event),
                'parent_process': self._extract_parent_process(event),
                'command_line': self._extract_command_line(event),
                'user': self._extract_user(event),
                'src_ip': self._extract_src_ip(event),
                'dst_ip': self._extract_dst_ip(event),
                'dst_port': self._extract_port(event),
                'bytes_sent': self._extract_bytes_sent(event),
                'bytes_recv': self._extract_bytes_recv(event),
                'is_malicious': 1,  # Mordor events are malicious by definition
                'technique': self._extract_technique(event)
            }

            return parsed

        except Exception as e:
            # Skip events that can't be parsed
            return None

    def _extract_process_name(self, event):
        """Extract process name from various possible fields"""
        possible_fields = [
            'process.name',
            'process_name',
            'Image',
            'ProcessName',
            'event_data.Image'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                # Extract just the filename
                if '\\' in str(val):
                    return str(val).split('\\')[-1]
                return str(val)

        return 'unknown.exe'

    def _extract_parent_process(self, event):
        """Extract parent process name"""
        possible_fields = [
            'process.parent.name',
            'ParentImage',
            'ParentProcessName',
            'event_data.ParentImage'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                if '\\' in str(val):
                    return str(val).split('\\')[-1]
                return str(val)

        return 'explorer.exe'

    def _extract_command_line(self, event):
        """Extract command line"""
        possible_fields = [
            'process.command_line',
            'CommandLine',
            'command_line',
            'event_data.CommandLine'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val and str(val).strip():
                return str(val)

        # Fallback to process name
        return self._extract_process_name(event)

    def _extract_user(self, event):
        """Extract user"""
        possible_fields = [
            'user.name',
            'User',
            'SubjectUserName',
            'event_data.User'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val and str(val).strip():
                return str(val)

        return 'unknown'

    def _extract_src_ip(self, event):
        """Extract source IP"""
        possible_fields = [
            'source.ip',
            'SourceIp',
            'src_ip',
            'IpAddress'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                return str(val)

        return '10.0.0.1'

    def _extract_dst_ip(self, event):
        """Extract destination IP"""
        possible_fields = [
            'destination.ip',
            'DestinationIp',
            'dst_ip',
            'TargetIp'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                return str(val)

        return '192.168.1.1'

    def _extract_port(self, event):
        """Extract destination port"""
        possible_fields = [
            'destination.port',
            'DestinationPort',
            'dst_port',
            'TargetPort'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                try:
                    return int(val)
                except:
                    pass

        return np.random.choice([80, 443, 445, 135, 139])

    def _extract_bytes_sent(self, event):
        """Extract bytes sent"""
        possible_fields = [
            'network.bytes_sent',
            'BytesSent',
            'bytes_sent'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                try:
                    return int(val)
                except:
                    pass

        return np.random.randint(100, 10000)

    def _extract_bytes_recv(self, event):
        """Extract bytes received"""
        possible_fields = [
            'network.bytes_received',
            'BytesReceived',
            'bytes_recv'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                try:
                    return int(val)
                except:
                    pass

        return np.random.randint(100, 10000)

    def _extract_technique(self, event):
        """Extract MITRE ATT&CK technique"""
        possible_fields = [
            'attack.technique',
            'mitre_attack.technique',
            'technique_id'
        ]

        for field in possible_fields:
            val = self._get_nested_field(event, field)
            if val:
                return str(val)

        # Try to infer from command line or process
        cmd = self._extract_command_line(event)
        process = self._extract_process_name(event)

        if 'powershell' in cmd.lower() or 'powershell' in process.lower():
            return 'T1059.001'
        elif 'mimikatz' in cmd.lower() or 'lsass' in cmd.lower():
            return 'T1003'
        elif 'wmic' in cmd.lower():
            return 'T1047'

        return 'unknown'

    def _get_nested_field(self, obj, field_path):
        """Get nested field value using dot notation"""
        try:
            fields = field_path.split('.')
            val = obj
            for field in fields:
                if isinstance(val, dict):
                    val = val.get(field)
                else:
                    return None

                if val is None:
                    return None

            return val
        except:
            return None

    def parse_file(self, file_path):
        """
        Parse a single Mordor JSON file

        Args:
            file_path: Path to Mordor JSON file

        Returns:
            DataFrame of parsed events
        """
        print(f"Parsing {file_path}...")

        events = []

        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                # Mordor files can be JSON array or NDJSON (newline-delimited JSON)
                content = f.read()

                if content.startswith('['):
                    # JSON array
                    data = json.loads(content)
                else:
                    # NDJSON
                    data = [json.loads(line) for line in content.split('\n') if line.strip()]

                for event in data:
                    parsed = self.parse_json_event(event)
                    if parsed:
                        events.append(parsed)

        except Exception as e:
            print(f"Error parsing {file_path}: {e}")

        if events:
            df = pd.DataFrame(events)
            print(f"  Parsed {len(df)} events")
            return df
        else:
            print(f"  No events parsed")
            return pd.DataFrame()

    def parse_all_files(self, max_files=None):
        """
        Parse all Mordor files in directory

        Args:
            max_files: Maximum number of files to parse (None = all)

        Returns:
            DataFrame of all parsed events
        """
        print(f"\n{'='*80}")
        print("PARSING MORDOR DATASETS")
        print(f"{'='*80}\n")

        json_files = list(self.mordor_dir.glob('*.json'))

        if not json_files:
            print(f"No JSON files found in {self.mordor_dir}")
            return pd.DataFrame()

        print(f"Found {len(json_files)} JSON files")

        if max_files:
            json_files = json_files[:max_files]
            print(f"Parsing first {max_files} files")

        all_events = []

        for file_path in tqdm(json_files, desc="Parsing files"):
            df = self.parse_file(file_path)
            if not df.empty:
                all_events.append(df)

        if all_events:
            combined_df = pd.concat(all_events, ignore_index=True)
            print(f"\n✅ Parsed {len(combined_df)} total events from {len(all_events)} files")

            # Print technique distribution
            print(f"\nMITRE Technique Distribution:")
            print(combined_df['technique'].value_counts().head(10))

            return combined_df
        else:
            print(f"\n⚠️  No events parsed")
            return pd.DataFrame()

    def save_parsed_data(self, df, output_path='data/real_datasets/mordor_parsed.parquet'):
        """Save parsed data"""
        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        df.to_parquet(output_path, index=False)
        print(f"\n✅ Saved parsed Mordor data to {output_path}")

def main():
    """Parse Mordor datasets"""
    parser = MordorDatasetParser()

    # Parse all files
    df = parser.parse_all_files(max_files=20)  # Limit to 20 files for now

    if not df.empty:
        # Save
        parser.save_parsed_data(df)

        # Print summary
        print(f"\n{'='*80}")
        print("DATASET SUMMARY")
        print(f"{'='*80}")
        print(f"\nTotal events: {len(df)}")
        print(f"Unique processes: {df['process_name'].nunique()}")
        print(f"Unique users: {df['user'].nunique()}")
        print(f"Unique techniques: {df['technique'].nunique()}")

        print(f"\nSample events:")
        print(df[['timestamp', 'process_name', 'command_line', 'technique']].head())

if __name__ == "__main__":
    main()

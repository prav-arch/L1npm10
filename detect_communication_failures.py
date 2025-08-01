#!/usr/bin/env python3
"""
Enhanced communication failure detection for DU→RU fronthaul analysis
Specifically detects cases where DU sends messages but RU doesn't receive or respond
"""

import json
import subprocess
import sys
from scapy.all import rdpcap, Ether, IP, UDP
from decimal import Decimal

class CommunicationFailureDetector:
    def __init__(self):
        self.DU_MAC = "00:11:22:33:44:67"
        self.RU_MAC = "6c:ad:ad:00:03:2a"
        self.model_path = "/tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf"
        
    def analyze_pcap_for_failures(self, pcap_file):
        """Analyze PCAP specifically for DU→RU communication failures"""
        print(f"🔍 ANALYZING COMMUNICATION FAILURES: {pcap_file}")
        print("=" * 70)
        
        try:
            packets = rdpcap(pcap_file)
            print(f"📊 Total packets loaded: {len(packets)}")
        except Exception as e:
            print(f"❌ Error reading PCAP: {e}")
            return None
        
        # Track DU messages and RU responses separately
        du_messages = []
        ru_responses = []
        communication_failures = []
        
        print("🔄 Processing packets for DU→RU communication patterns...")
        
        for i, packet in enumerate(packets):
            if not Ether in packet:
                continue
                
            src_mac = packet[Ether].src.lower()
            dst_mac = packet[Ether].dst.lower()
            timestamp = float(packet.time)
            
            # Collect DU→RU messages
            if src_mac == self.DU_MAC.lower() and dst_mac == self.RU_MAC.lower():
                du_msg = {
                    'packet_id': i,
                    'timestamp': timestamp,
                    'size': len(packet),
                    'responded': False,
                    'response_time': None
                }
                du_messages.append(du_msg)
                
            # Collect RU→DU responses
            elif src_mac == self.RU_MAC.lower() and dst_mac == self.DU_MAC.lower():
                ru_resp = {
                    'packet_id': i,
                    'timestamp': timestamp,
                    'size': len(packet)
                }
                ru_responses.append(ru_resp)
        
        print(f"📤 DU→RU messages found: {len(du_messages)}")
        print(f"📥 RU→DU responses found: {len(ru_responses)}")
        
        # Analyze response patterns
        response_window = 0.001  # 1ms response window for fronthaul
        unresponded_messages = []
        
        print("\n🔄 Analyzing response patterns...")
        
        for du_msg in du_messages:
            # Look for corresponding RU response within time window
            for ru_resp in ru_responses:
                if (ru_resp['timestamp'] > du_msg['timestamp'] and 
                    ru_resp['timestamp'] - du_msg['timestamp'] <= response_window):
                    du_msg['responded'] = True
                    du_msg['response_time'] = ru_resp['timestamp'] - du_msg['timestamp']
                    break
            
            # Track unresponded messages as communication failures
            if not du_msg['responded']:
                failure = {
                    'packet_id': du_msg['packet_id'],
                    'timestamp': du_msg['timestamp'],
                    'size': du_msg['size'],
                    'issue_type': 'NO_RU_RESPONSE',
                    'severity': 'CRITICAL',
                    'description': f"DU message #{du_msg['packet_id']} sent but RU never responded within {response_window*1000:.1f}ms"
                }
                unresponded_messages.append(failure)
                communication_failures.append(failure)
        
        # Calculate communication statistics
        total_du_messages = len(du_messages)
        responded_messages = sum(1 for msg in du_messages if msg['responded'])
        failure_rate = ((total_du_messages - responded_messages) / total_du_messages * 100) if total_du_messages > 0 else 0
        
        print(f"\n📈 COMMUNICATION ANALYSIS RESULTS:")
        print("-" * 50)
        print(f"Total DU→RU messages: {total_du_messages}")
        print(f"Messages with RU response: {responded_messages}")
        print(f"Unresponded messages: {len(unresponded_messages)}")
        print(f"Communication failure rate: {failure_rate:.1f}%")
        
        if unresponded_messages:
            print(f"\n🚨 CRITICAL: {len(unresponded_messages)} DU MESSAGES WITHOUT RU RESPONSE")
            print("-" * 50)
            for failure in unresponded_messages[:10]:  # Show first 10
                print(f"Packet {failure['packet_id']}: No RU response (Time: {failure['timestamp']:.6f}s)")
        
        # Analyze timing patterns for failures
        silent_periods = self.detect_silent_periods(du_messages, ru_responses)
        
        analysis_data = {
            'total_du_messages': total_du_messages,
            'responded_messages': responded_messages,
            'failure_rate': failure_rate,
            'communication_failures': communication_failures[:20],  # Limit for prompt
            'silent_periods': silent_periods,
            'unresponded_count': len(unresponded_messages)
        }
        
        return analysis_data
    
    def detect_silent_periods(self, du_messages, ru_responses):
        """Detect periods where RU goes silent despite DU messages"""
        silent_periods = []
        
        if not du_messages or not ru_responses:
            return silent_periods
        
        # Sort by timestamp
        du_sorted = sorted(du_messages, key=lambda x: x['timestamp'])
        ru_sorted = sorted(ru_responses, key=lambda x: x['timestamp'])
        
        # Look for gaps where DU keeps sending but RU stops responding
        silent_threshold = 0.01  # 10ms of silence is concerning
        
        for i in range(len(du_sorted) - 1):
            current_time = du_sorted[i]['timestamp']
            next_time = du_sorted[i + 1]['timestamp']
            
            # Check if there are any RU responses in this time window
            ru_in_window = [r for r in ru_sorted if current_time <= r['timestamp'] <= next_time]
            
            if not ru_in_window and (next_time - current_time) > silent_threshold:
                silent_periods.append({
                    'start_time': current_time,
                    'end_time': next_time,
                    'duration_ms': (next_time - current_time) * 1000,
                    'severity': 'CRITICAL' if (next_time - current_time) > 0.1 else 'HIGH'
                })
        
        return silent_periods
    
    def create_failure_analysis_prompt(self, analysis_data, filename):
        """Create AI prompt focused on communication failures"""
        
        def serialize_for_json(obj):
            if isinstance(obj, Decimal):
                return float(obj)
            elif hasattr(obj, '__dict__'):
                return {k: serialize_for_json(v) for k, v in obj.__dict__.items()}
            elif isinstance(obj, list):
                return [serialize_for_json(item) for item in obj]
            elif isinstance(obj, dict):
                return {k: serialize_for_json(v) for k, v in obj.items()}
            return obj
        
        prompt = f"""<s>[INST] You are analyzing a CRITICAL 5G fronthaul communication failure between DU (00:11:22:33:44:67) and RU (6c:ad:ad:00:03:2a).

COMMUNICATION BREAKDOWN ANALYSIS:
File: {filename}
Total DU→RU messages: {analysis_data['total_du_messages']}
Messages with RU response: {analysis_data['responded_messages']}
FAILURE RATE: {analysis_data['failure_rate']:.1f}% of DU messages got NO RU response

CRITICAL COMMUNICATION FAILURES:
{json.dumps(serialize_for_json(analysis_data['communication_failures']), indent=2)}

SILENT PERIODS (RU not responding):
{json.dumps(serialize_for_json(analysis_data['silent_periods']), indent=2)}

STREAM YOUR ANALYSIS focusing on:

1. ONE-WAY COMMUNICATION BREAKDOWN:
   - Why is RU not responding to {analysis_data['unresponded_count']} DU messages?
   - What could cause {analysis_data['failure_rate']:.1f}% communication failure rate?
   - Is RU receiving DU messages but unable to respond?
   - Is there a physical layer problem preventing RU from receiving?

2. ROOT CAUSE ANALYSIS:
   - Physical connectivity issues (fiber, cables, connectors)
   - RU power supply problems
   - RU hardware failure or malfunction
   - Signal interference or attenuation
   - Protocol stack issues on RU side

3. IMMEDIATE TROUBLESHOOTING STEPS:
   - Check RU power status and LED indicators
   - Verify physical fiber/cable connections
   - Test signal strength and quality
   - Check RU firmware and configuration
   - Validate network interface status

For each critical finding, output:
🚨 COMMUNICATION FAILURE: [ROOT CAUSE] - CRITICAL
📊 IMPACT: {analysis_data['failure_rate']:.1f}% of DU messages are not reaching RU
🔧 ACTION: [Specific troubleshooting step]

Focus on why RU is not receiving or responding to DU messages.

Start your analysis now: [/INST]</s>"""
        
        return prompt
    
    def run_failure_analysis(self, pcap_file):
        """Complete communication failure analysis with AI recommendations"""
        analysis_data = self.analyze_pcap_for_failures(pcap_file)
        
        if not analysis_data:
            print("❌ Analysis failed - no data to process")
            return
        
        if analysis_data['failure_rate'] > 10:  # More than 10% failure rate
            print(f"\n🚨 CRITICAL COMMUNICATION FAILURE DETECTED: {analysis_data['failure_rate']:.1f}% failure rate")
            
            prompt = self.create_failure_analysis_prompt(analysis_data, pcap_file)
            
            print("\n🤖 STREAMING AI ANALYSIS FOR COMMUNICATION FAILURES:")
            print("=" * 70)
            
            try:
                cmd = [
                    "/tmp/llama.cpp/build/bin/llama-cli",
                    "--model", self.model_path,
                    "--prompt", prompt,
                    "--n-predict", "1000",
                    "--temp", "0.1",
                    "--ctx-size", "4096",
                    "--stream",
                    "--no-display-prompt"
                ]
                
                process = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    text=True,
                    bufsize=1
                )
                
                for line in iter(process.stdout.readline, ''):
                    if line.strip():
                        print(f"📡 {line.strip()}")
                
                process.wait()
                
            except Exception as e:
                print(f"⚠️ AI analysis error: {e}")
                print("Manual analysis suggests checking RU connectivity and power")
        
        else:
            print(f"✅ Communication appears healthy: {analysis_data['failure_rate']:.1f}% failure rate is acceptable")

def main():
    if len(sys.argv) != 2:
        print("Usage: python detect_communication_failures.py <pcap_file>")
        print("Example: python detect_communication_failures.py fronthaul_dump.pcap")
        return
    
    pcap_file = sys.argv[1]
    detector = CommunicationFailureDetector()
    detector.run_failure_analysis(pcap_file)

if __name__ == "__main__":
    main()
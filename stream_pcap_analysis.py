#!/usr/bin/env python3
"""
Unified DU-RU Fronthaul Communication Analysis
Detects communication failures, timing violations, and provides AI recommendations
Fixed "Argument list too long" error by using temporary files for AI analysis
"""

import sys
import subprocess
import json
import tempfile
import os
from scapy.all import rdpcap, Ether, IP, UDP
from datetime import datetime
import argparse
from decimal import Decimal

def serialize_for_json(obj):
    """Convert objects to JSON serializable format"""
    if isinstance(obj, (Decimal, float)):
        return float(obj)
    elif hasattr(obj, '__float__'):
        return float(obj)
    elif isinstance(obj, dict):
        return {k: serialize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [serialize_for_json(item) for item in obj]
    elif hasattr(obj, 'isoformat'):
        return obj.isoformat()
    else:
        return obj

class UnifiedFronthaulAnalyzer:
    def __init__(self, model_path="/tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf"):
        self.model_path = model_path
        self.DU_MAC = "00:11:22:33:44:67"
        self.RU_MAC = "6c:ad:ad:00:03:2a"
        self.detected_anomalies = []
        self.llama_binary = "/tmp/llama.cpp/build/bin/llama-cli"
        
    def get_communication_direction(self, src_mac, dst_mac):
        """Determine communication direction between DU and RU"""
        src_lower = src_mac.lower()
        dst_lower = dst_mac.lower()
        
        if src_lower == self.DU_MAC.lower() and dst_lower == self.RU_MAC.lower():
            return 'DU_TO_RU'
        elif src_lower == self.RU_MAC.lower() and dst_lower == self.DU_MAC.lower():
            return 'RU_TO_DU'
        return None
    
    def analyze_communication_failures(self, packets):
        """Main analysis function for DU-RU communication failures"""
        print("ANALYZING FRONTHAUL COMMUNICATION FAILURES")
        print("=" * 70)
        
        # Track DU messages and RU responses separately
        du_messages = []
        ru_responses = []
        communication_failures = []
        latency_violations = []
        jitter_issues = []
        packet_loss_events = []
        
        print("Processing packets for fronthaul analysis...")
        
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
                    'response_time': None,
                    'latency_us': None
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
        
        print(f"DU→RU messages found: {len(du_messages)}")
        print(f"RU→DU responses found: {len(ru_responses)}")
        
        # Analyze fronthaul requirements
        response_window = 0.0001  # 100μs critical threshold for 5G fronthaul
        extended_window = 0.001   # 1ms extended window
        
        print("Analyzing fronthaul timing requirements...")
        
        # Match DU messages with RU responses
        for du_msg in du_messages:
            du_time = du_msg['timestamp']
            
            # Find matching RU response within timing windows
            for ru_resp in ru_responses:
                ru_time = ru_resp['timestamp']
                time_diff = ru_time - du_time
                
                # Must be after DU message and within extended window
                if 0 < time_diff <= extended_window:
                    du_msg['responded'] = True
                    du_msg['response_time'] = ru_time
                    du_msg['latency_us'] = time_diff * 1000000  # Convert to microseconds
                    
                    # Check for latency violations
                    if time_diff > response_window:
                        violation = {
                            'du_packet_id': du_msg['packet_id'],
                            'ru_packet_id': ru_resp['packet_id'],
                            'latency_us': time_diff * 1000000,
                            'timestamp': du_time,
                            'severity': 'CRITICAL' if time_diff > 0.001 else 'HIGH'
                        }
                        latency_violations.append(violation)
                    break
        
        # Identify communication failures (DU messages without RU response)
        for du_msg in du_messages:
            if not du_msg['responded']:
                failure = {
                    'packet_id': du_msg['packet_id'],
                    'timestamp': du_msg['timestamp'],
                    'issue_type': 'NO_RU_RESPONSE',
                    'severity': 'CRITICAL',
                    'description': f"DU message #{du_msg['packet_id']} - RU never responded (>1ms timeout)"
                }
                communication_failures.append(failure)
        
        # Calculate metrics
        total_du_messages = len(du_messages)
        responded_messages = sum(1 for msg in du_messages if msg['responded'])
        failure_rate = ((total_du_messages - responded_messages) / total_du_messages * 100) if total_du_messages > 0 else 0
        
        # Calculate average latency for responded messages
        latencies = [msg['latency_us'] for msg in du_messages if msg['latency_us'] is not None]
        avg_latency = sum(latencies) / len(latencies) if latencies else 0
        
        # Analyze jitter (variation in latency)
        if len(latencies) > 1:
            jitter_values = []
            for i in range(1, len(latencies)):
                jitter = abs(latencies[i] - latencies[i-1])
                if jitter > 50:  # >50μs jitter threshold
                    jitter_issues.append({
                        'packet_pair': [i-1, i],
                        'jitter_us': jitter,
                        'severity': 'HIGH' if jitter > 100 else 'MEDIUM'
                    })
        
        # Detect packet loss patterns
        time_windows = self.analyze_packet_loss_windows(packets, du_messages, ru_responses)
        packet_loss_events = [window for window in time_windows if window['loss_rate'] > 0.2]  # >20% loss
        
        # Display results
        print()
        print("FRONTHAUL ANALYSIS RESULTS:")
        print("-" * 50)
        print(f"Total DU→RU messages: {total_du_messages}")
        print(f"Messages with RU response: {responded_messages}")
        print(f"Communication failure rate: {failure_rate:.1f}%")
        print(f"Average round-trip latency: {avg_latency:.1f}μs")
        print(f"Ultra-low latency violations (>100μs): {len(latency_violations)}")
        print(f"Jitter issues detected: {len(jitter_issues)}")
        print(f"Packet loss events: {len(packet_loss_events)}")
        
        if communication_failures:
            print(f"CRITICAL: {len(communication_failures)} DU MESSAGES WITHOUT RU RESPONSE")
        if latency_violations:
            print(f"WARNING: {len(latency_violations)} LATENCY VIOLATIONS (>100μs)")
        if jitter_issues:
            max_jitter = max(issue['jitter_us'] for issue in jitter_issues)
            print(f"WARNING: JITTER DETECTED - {max_jitter:.1f}μs maximum")
        
        # Prepare data for AI analysis
        analysis_data = {
            'total_du_messages': total_du_messages,
            'responded_messages': responded_messages,
            'communication_failures': communication_failures[:10],  # Limit for AI analysis
            'failure_rate': float(failure_rate),
            'avg_latency_us': float(avg_latency),
            'latency_violations': len(latency_violations),
            'jitter_issues': len(jitter_issues),
            'packet_loss_events': len(packet_loss_events),
            'equipment_info': {
                'DU_MAC': self.DU_MAC,
                'RU_MAC': self.RU_MAC
            }
        }
        
        return analysis_data
    
    def analyze_packet_loss_windows(self, packets, du_messages, ru_responses, window_size=1.0):
        """Analyze packet loss in time windows"""
        if not packets:
            return []
        
        start_time = float(packets[0].time) if hasattr(packets[0], 'time') else 0
        end_time = float(packets[-1].time) if hasattr(packets[-1], 'time') else start_time + 1
        
        windows = []
        current_time = start_time
        
        while current_time < end_time:
            window_end = current_time + window_size
            
            # Count messages and responses in this window
            window_du_msgs = [msg for msg in du_messages if current_time <= msg['timestamp'] < window_end]
            window_ru_resps = [resp for resp in ru_responses if current_time <= resp['timestamp'] < window_end]
            
            if window_du_msgs:
                expected_responses = len(window_du_msgs)
                actual_responses = len(window_ru_resps)
                loss_rate = (expected_responses - actual_responses) / expected_responses
                
                windows.append({
                    'start_time': current_time,
                    'end_time': window_end,
                    'expected_responses': expected_responses,
                    'actual_responses': actual_responses,
                    'loss_rate': loss_rate
                })
            
            current_time = window_end
        
        return windows
    
    def run_ai_analysis_safe(self, analysis_data):
        """Run AI analysis using temporary file to avoid 'Argument list too long' error"""
        print()
        print("STREAMING AI ANALYSIS FOR FRONTHAUL FAILURES:")
        print("=" * 70)
        
        try:
            # Create a prompt for the AI analysis
            prompt = self.create_fronthaul_analysis_prompt(analysis_data)
            
            # Write prompt to temporary file to avoid command line length limits
            with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', delete=False) as temp_file:
                temp_file.write(prompt)
                temp_file_path = temp_file.name
            
            try:
                # Run llama-cli with file input instead of command line arguments
                cmd = [
                    self.llama_binary,
                    "-m", self.model_path,
                    "-f", temp_file_path,  # Read from file instead of -p parameter
                    "-n", "1024",
                    "--temp", "0.1",
                    "-c", "2048"
                ]
                
                print("Analyzing fronthaul communication issues...")
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
                
                if result.returncode == 0:
                    print("FRONTHAUL ISSUE ANALYSIS:")
                    print("-" * 40)
                    ai_response = result.stdout.strip()
                    
                    # Process and format the AI response
                    self.format_ai_fronthaul_analysis(ai_response, analysis_data)
                else:
                    print(f"AI analysis error: {result.stderr}")
                    self.provide_fallback_analysis(analysis_data)
                    
            finally:
                # Clean up temporary file
                if os.path.exists(temp_file_path):
                    os.unlink(temp_file_path)
                    
        except subprocess.TimeoutExpired:
            print("AI analysis timed out, providing fallback analysis...")
            self.provide_fallback_analysis(analysis_data)
        except Exception as e:
            print(f"AI Analysis error: {e}")
            self.provide_fallback_analysis(analysis_data)
    
    def create_fronthaul_analysis_prompt(self, data):
        """Create a focused prompt for fronthaul analysis"""
        prompt = f"""You are a 5G network expert analyzing fronthaul communication between DU and RU equipment.

ANALYSIS DATA:
- Total DU messages: {data['total_du_messages']}
- Messages with RU response: {data['responded_messages']}
- Communication failure rate: {data['failure_rate']:.1f}%
- Average latency: {data['avg_latency_us']:.1f}μs
- Latency violations: {data['latency_violations']}
- Jitter issues: {data['jitter_issues']}
- Packet loss events: {data['packet_loss_events']}
- DU MAC: {data['equipment_info']['DU_MAC']}
- RU MAC: {data['equipment_info']['RU_MAC']}

REQUIREMENTS:
- 5G fronthaul requires ≤100μs latency
- Jitter should be <50μs
- Packet loss should be <1%

CRITICAL ISSUE: DU is sending messages but RU is not responding in {data['failure_rate']:.1f}% of cases.

Provide specific analysis for each issue type found and actionable remediation steps. Focus on the DU→RU communication breakdown."""
        
        return prompt
    
    def format_ai_fronthaul_analysis(self, ai_response, data):
        """Format and display AI analysis with fronthaul-specific formatting"""
        lines = ai_response.split('\n')
        
        for line in lines:
            line = line.strip()
            if not line:
                continue
                
            # Format different types of analysis
            if any(keyword in line.lower() for keyword in ['critical', 'urgent', 'failure', 'violation']):
                print(f"FRONTHAUL ISSUE: {line}")
            elif any(keyword in line.lower() for keyword in ['latency', 'timing', 'jitter', 'loss']):
                print(f"MEASUREMENT: {line}")
            elif any(keyword in line.lower() for keyword in ['recommend', 'check', 'verify', 'test']):
                print(f"REMEDIATION: {line}")
            elif any(keyword in line.lower() for keyword in ['cause', 'reason', 'likely']):
                print(f"ROOT CAUSE: {line}")
            elif any(keyword in line.lower() for keyword in ['action', 'step', 'immediate']):
                print(f"ACTION PLAN: {line}")
            else:
                print(f"ANALYSIS: {line}")
    
    def provide_fallback_analysis(self, data):
        """Provide expert analysis when AI is unavailable"""
        print("EXPERT FRONTHAUL ANALYSIS:")
        print("-" * 40)
        
        # Communication breakdown analysis
        if data['failure_rate'] > 5:
            print(f"FRONTHAUL ISSUE: COMMUNICATION_BREAKDOWN - CRITICAL")
            print(f"MEASUREMENT: {data['failure_rate']:.1f}% of DU control messages received no RU response")
            print("REMEDIATION: Verify RU power status, check physical fiber connections, test signal strength")
            print()
        
        # Latency violation analysis
        if data['avg_latency_us'] > 100:
            print(f"FRONTHAUL ISSUE: ULTRA_LOW_LATENCY_VIOLATION - CRITICAL")
            print(f"MEASUREMENT: {data['latency_violations']} messages exceeded 100μs (avg: {data['avg_latency_us']:.1f}μs vs required ≤100μs)")
            print("REMEDIATION: Check DU processing delays, network congestion, and hardware bottlenecks")
            print()
        
        # Severe timing issues
        if data['avg_latency_us'] > 1000:
            print(f"FRONTHAUL ISSUE: SEVERE_LATENCY_VIOLATION - CRITICAL")
            print(f"MEASUREMENT: Round-trip latencies averaging {data['avg_latency_us']:.1f}μs detected ({data['avg_latency_us']/100:.1f}x over threshold)")
            print("REMEDIATION: Immediate investigation of network path and hardware performance")
            print()
        
        # Jitter analysis
        if data['jitter_issues'] > 0:
            print(f"FRONTHAUL ISSUE: JITTER_VIOLATION - HIGH")
            print(f"MEASUREMENT: {data['jitter_issues']} jitter events exceeding 50μs synchronization threshold")
            print("REMEDIATION: Check buffer management, clock synchronization, and network stability")
            print()
        
        # Packet loss analysis  
        if data['packet_loss_events'] > 0:
            print(f"FRONTHAUL ISSUE: PACKET_LOSS_BURST - HIGH")
            print(f"MEASUREMENT: {data['packet_loss_events']} windows with >20% packet loss detected affecting protocol reliability")
            print("REMEDIATION: Inspect physical layer - cables, connectors, interference sources")
            print()
        
        # Root cause analysis
        print("ROOT CAUSE ANALYSIS:")
        if data['failure_rate'] > 10:
            print("Primary issue appears to be RU processing delays or connectivity problems")
        if data['avg_latency_us'] > 200:
            print("Secondary issue is network congestion causing timing violations")
        print("Recommend immediate physical layer inspection and RU diagnostics")
        print()
        
        # Action plan
        print("IMMEDIATE ACTIONS REQUIRED:")
        print("1. Check RU power status and LED indicators")
        print("2. Verify all fiber optic connections and signal quality")
        print("3. Test DU-RU link with reduced traffic load")
        print("4. Update RU firmware if outdated")
        print("5. Monitor for electromagnetic interference")

def main():
    if len(sys.argv) != 2:
        print("Usage: python stream_pcap_analysis.py <pcap_file>")
        print("Example: python stream_pcap_analysis.py fronthaul_capture.pcap")
        sys.exit(1)
    
    pcap_file = sys.argv[1]
    
    if not os.path.exists(pcap_file):
        print(f"Error: PCAP file '{pcap_file}' not found")
        sys.exit(1)
    
    print("Starting streaming fronthaul analysis...")
    print("=" * 60)
    print(f"Processing: {pcap_file}")
    
    try:
        # Load packets
        packets = rdpcap(pcap_file)
        print(f"Total Packets: {len(packets)}")
        
        # Initialize analyzer
        analyzer = UnifiedFronthaulAnalyzer()
        
        # Run comprehensive analysis
        analysis_results = analyzer.analyze_communication_failures(packets)
        
        print(f"DU→RU Communications: {analysis_results['total_du_messages']}")
        print(f"Timing Violations: {analysis_results['latency_violations']}")
        print(f"CRITICAL DU→RU Issues: {len(analysis_results['communication_failures'])}")
        
        # Display critical communication failures
        if analysis_results['communication_failures']:
            print()
            print("CRITICAL DU→RU COMMUNICATION FAILURES:")
            print(json.dumps(analysis_results['communication_failures'], indent=2))
        
        # Run AI analysis
        analyzer.run_ai_analysis_safe(analysis_results)
        
    except Exception as e:
        print(f"Error processing PCAP file: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
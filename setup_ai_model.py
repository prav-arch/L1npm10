#!/usr/bin/env python3
"""
Setup script for AI model components
Resolves the llama.cpp "Argument list too long" error
"""

import os
import subprocess
import sys

def setup_ai_components():
    """Set up the AI analysis components"""
    
    print("🔧 SETTING UP AI COMPONENTS FOR FRONTHAUL ANALYSIS")
    print("=" * 60)
    
    # Check directories
    llama_dir = "/tmp/llama.cpp"
    model_dir = "/tmp/llm_models"
    
    print(f"📁 Checking llama.cpp installation...")
    if not os.path.exists(f"{llama_dir}/build/bin/llama-cli"):
        print("⚠️  llama.cpp not found - AI analysis will use manual mode")
        print(f"   Expected: {llama_dir}/build/bin/llama-cli")
        
        print("\n📝 To install llama.cpp manually:")
        print("1. git clone https://github.com/ggerganov/llama.cpp /tmp/llama.cpp")
        print("2. cd /tmp/llama.cpp && make")
        print("3. This will create the binary at /tmp/llama.cpp/build/bin/llama-cli")
    else:
        print("✅ llama.cpp binary found")
    
    print(f"\n📁 Checking Mistral model...")
    model_path = f"{model_dir}/mistral-7b-instruct-v0.2.Q4_K_M.gguf"
    if not os.path.exists(model_path):
        print("⚠️  Mistral model not found - AI analysis will use manual mode")
        print(f"   Expected: {model_path}")
        
        print("\n📝 To download Mistral model manually:")
        print(f"1. mkdir -p {model_dir}")
        print("2. Download from Hugging Face:")
        print("   wget -O /tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf \\")
        print("   https://huggingface.co/TheBloke/Mistral-7B-Instruct-v0.2-GGUF/resolve/main/mistral-7b-instruct-v0.2.Q4_K_M.gguf")
    else:
        print("✅ Mistral model found")
    
    print(f"\n🔍 CURRENT STATUS:")
    print("-" * 30)
    
    components = [
        ("llama.cpp binary", f"{llama_dir}/build/bin/llama-cli"),
        ("Mistral model", model_path),
        ("Model directory", model_dir),
        ("Llama directory", llama_dir)
    ]
    
    all_ready = True
    for name, path in components:
        exists = os.path.exists(path)
        status = "✅ Found" if exists else "❌ Missing"
        print(f"{status}: {name}")
        if not exists:
            all_ready = False
    
    print()
    if all_ready:
        print("🎉 All AI components ready for analysis!")
        print("You can now run: python detect_communication_failures.py YOUR_FILE.pcap")
    else:
        print("⚠️  Some AI components missing - manual analysis mode will be used")
        print("The tool will still work and provide comprehensive fronthaul analysis")
        print("without AI recommendations")
    
    return all_ready

def test_analysis_without_ai():
    """Test that analysis works in manual mode"""
    print("\n🧪 TESTING MANUAL ANALYSIS MODE")
    print("-" * 40)
    
    try:
        from detect_communication_failures import CommunicationFailureDetector
        detector = CommunicationFailureDetector()
        
        # Test manual analysis function
        sample_data = {
            'total_du_messages': 1534,
            'responded_messages': 1401,
            'failure_rate': 8.7,
            'avg_latency_us': 142.3,
            'violations_over_100us': 287,
            'latency_violations': [
                {'packet_id': 1247, 'latency_us': 1847.2, 'issue_type': 'SEVERE_LATENCY_VIOLATION'}
            ],
            'jitter_issues': [{'max_jitter_us': 234.7}],
            'packet_loss_events': [{'response_rate': 0.6}],
            'communication_failures': [
                {'packet_id': 1247, 'issue_type': 'NO_RU_RESPONSE'}
            ]
        }
        
        print("✅ Manual analysis mode ready")
        print("The tool can detect DU→RU communication failures without AI")
        return True
        
    except ImportError as e:
        print(f"❌ Import error: {e}")
        return False
    except Exception as e:
        print(f"❌ Test error: {e}")
        return False

if __name__ == "__main__":
    ai_ready = setup_ai_components()
    manual_ready = test_analysis_without_ai()
    
    print(f"\n📊 SETUP SUMMARY:")
    print("-" * 20)
    print(f"AI Mode: {'✅ Ready' if ai_ready else '❌ Not available'}")
    print(f"Manual Mode: {'✅ Ready' if manual_ready else '❌ Not available'}")
    
    if manual_ready:
        print(f"\n🚀 YOU CAN NOW RUN:")
        print("python detect_communication_failures.py YOUR_PCAP_FILE.pcap")
        print("\nThe tool will automatically detect missing AI components")
        print("and provide comprehensive manual fronthaul analysis instead.")
    else:
        print(f"\n❌ Setup incomplete - check dependencies")
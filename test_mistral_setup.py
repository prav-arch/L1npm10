#!/usr/bin/env python3

import os
import subprocess
import sys

def test_mistral_model():
    """Test if Mistral model is working with llama-cli"""
    
    model_path = "/tmp/llm_models/mistral-7b-instruct-v0.2.Q4_K_M.gguf"
    
    print("Testing Mistral Model Setup")
    print("=" * 40)
    
    # Check if model exists
    if not os.path.exists(model_path):
        print(f"❌ Model not found at: {model_path}")
        return False
    
    print(f"✅ Model found: {model_path}")
    print(f"📏 Model size: {os.path.getsize(model_path) / (1024**3):.2f} GB")
    
    # Check if llama-cli exists
    if not os.path.exists("./llama-cli"):
        print("❌ llama-cli binary not found")
        return False
    
    print("✅ llama-cli binary found")
    
    # Test simple inference
    test_prompt = "<s>[INST] Analyze this network scenario: A 5G DU-RU fronthaul link shows 150μs latency. Is this acceptable? [/INST]</s>"
    
    cmd = [
        "./llama-cli",
        "--model", model_path,
        "--prompt", test_prompt,
        "--n-predict", "100",
        "--temp", "0.1",
        "--ctx-size", "2048"
    ]
    
    print("\n🧪 Testing inference...")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        
        if result.returncode == 0:
            print("✅ Mistral inference successful!")
            print("📤 Sample output:")
            print("-" * 30)
            print(result.stdout[:200] + "..." if len(result.stdout) > 200 else result.stdout)
            return True
        else:
            print(f"❌ Inference failed: {result.stderr}")
            return False
            
    except subprocess.TimeoutExpired:
        print("⏰ Test timeout - model might be loading slowly")
        return False
    except Exception as e:
        print(f"❌ Test error: {str(e)}")
        return False

if __name__ == "__main__":
    success = test_mistral_model()
    
    if success:
        print("\n🎉 Your Mistral setup is ready!")
        print("\nNow you can run:")
        print("  python stream_pcap_analysis.py your_file.pcap")
        sys.exit(0)
    else:
        print("\n⚠️  Setup needs attention")
        sys.exit(1)
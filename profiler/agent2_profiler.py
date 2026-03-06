import socket
import json
import math
import sys
import os
import csv

# Path where the file will be saved inside the container
ANOMALY_FILE = '/app/logs/anomalies_found.csv'

def init_csv():
    # Force Python to build the '/app/logs' folder if it doesn't exist
    os.makedirs(os.path.dirname(ANOMALY_FILE), exist_ok=True)
    
    # Create the CSV and write the header row if it doesn't exist yet
    if not os.path.exists(ANOMALY_FILE):
        with open(ANOMALY_FILE, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Entropy_Score', 'Timestamp', 'Source_IP', 'Dest_IP', 'Action', 'Path', 'User_Agent'])

def calculate_entropy(text):
    if not text: return 0
    prob = [float(text.count(c)) / len(text) for c in dict.fromkeys(list(text))]
    return -sum([p * math.log(p) / math.log(2.0) for p in prob])

def analyze_entropy(log_entry):
    path = log_entry.get('path', '')
    ua = log_entry.get('user_agent', '')
    text = f"{path} {ua}"
    
    score = calculate_entropy(text)
    
    # Threshold tuned to 5.4 to filter out normal noisy User-Agents
    # Change the threshold from 5.4 down to 4.5
    if score > 5.05 and len(text) > 40:
        # 1. Print the exact anomaly to the screen
        print("\n" + "🔥"*25, flush=True)
        print(f"🚨 ANOMALY FOUND! Score: {score:.2f}", flush=True)
        print(f"IP: {log_entry.get('src_ip', 'Unknown')} -> {log_entry.get('dest_ip', 'Unknown')}", flush=True)
        print(f"Payload: {text}", flush=True)
        print("🔥"*25 + "\n", flush=True)

        # 2. Write the details to the CSV file
        try:
            with open(ANOMALY_FILE, 'a', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                writer.writerow([
                    round(score, 2),
                    log_entry.get('timestamp', ''),
                    log_entry.get('src_ip', ''),
                    log_entry.get('dest_ip', ''),
                    log_entry.get('action', ''),
                    path,
                    ua
                ])
                
                # --- CRITICAL FIX FOR WINDOWS/DOCKER SYNC ---
                f.flush()            # Force Python to clear its internal buffer
                os.fsync(f.fileno()) # Force Windows/Docker to write to the physical hard drive immediately
                
        except Exception as e:
            # Make the error IMPOSSIBLE to miss in the terminal if Windows locks the file
            print("\n" + "❌"*25, flush=True)
            print(f"CRITICAL ERROR SAVING TO CSV: {e}", flush=True)
            print("CLOSE THE CSV FILE IF YOU HAVE IT OPEN IN EXCEL/NOTEPAD!", flush=True)
            print("❌"*25 + "\n", flush=True)

def start_server():
    init_csv() # Initialize the CSV file when the server starts
    
    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1) # Allows immediate port reuse
    server_socket.bind(('0.0.0.0', 9000))
    server_socket.listen(5)
    print("✅ Fast Analyzer (Entropy) listening... ready to log threats to CSV!", flush=True)

    total_processed = 0

    while True:
        try:
            conn, addr = server_socket.accept()
            with conn:
                buffer = ""
                while True:
                    data = conn.recv(16384) # 16KB buffer for max speed
                    if not data: break
                    buffer += data.decode('utf-8')
                    
                    while '\n' in buffer:
                        line, buffer = buffer.split('\n', 1)
                        if line.strip():
                            try:
                                log_entry = json.loads(line)
                                analyze_entropy(log_entry)
                                
                                total_processed += 1
                                if total_processed % 50000 == 0:
                                    print(f"🚀 Speed: Processed {total_processed} rows...", flush=True)

                            except Exception:
                                pass # Silently ignore malformed JSON to keep speed up
        except Exception as e:
            print(f"Connection Error: {e}", flush=True)

if __name__ == "__main__":
    start_server()
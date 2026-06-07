from flask import Flask, jsonify, request
from flask_cors import CORS
import json
import os
import subprocess

app = Flask(__name__)
CORS(app)

BLOCKLIST_FILE = 'blocklist.txt'

def get_blocked_ips():
    """Read blocked IPs from file"""
    if not os.path.exists(BLOCKLIST_FILE):
        return []
    with open(BLOCKLIST_FILE, 'r') as f:
        ips = [line.strip() for line in f.readlines() if line.strip()]
    return ips

def save_blocked_ips(ips):
    """Save blocked IPs to file"""
    with open(BLOCKLIST_FILE, 'w') as f:
        for ip in ips:
            f.write(ip + '\n')

def get_ml_prediction(port, size, count):
    """Call Shristi's predict.py"""
    try:
        result = subprocess.run(
            ['python', 'predict.py', str(port), str(size), str(count)],
            capture_output=True, text=True, timeout=2
        )
        output = result.stdout.strip().split('\n')
        app_type = output[0].replace('App: ', '') if len(output) > 0 else 'Unknown'
        block = output[1].replace('Block: ', '') == 'YES' if len(output) > 1 else False
        return app_type, block
    except:
        return 'Unknown', False

# ── GET all packets ──
@app.route('/packets')
def get_packets():
    try:
        if os.path.exists('packets.json'):
            with open('packets.json', 'r') as f:
                packets = json.load(f)
                blocked_ips = get_blocked_ips()
                for packet in packets:
                    try:
                        port = packet.get('port', 0)
                        size = packet.get('bytes', 0)
                        app_type, should_block = get_ml_prediction(port, size, 1)
                        packet['app_type'] = app_type

                        # Check dynamic blocklist too
                        if packet.get('dest_ip') in blocked_ips or packet.get('src_ip') in blocked_ips:
                            packet['ml_status'] = 'BLOCKED'
                            packet['status'] = 'BLOCKED'
                        else:
                            packet['ml_status'] = 'BLOCKED' if should_block else packet.get('status', 'ALLOWED')
                    except:
                        packet['app_type'] = 'Unknown'
                        packet['ml_status'] = packet.get('status', 'ALLOWED')
                return jsonify(packets)
    except:
        pass
    return jsonify([])

# ── GET blocked IPs list ──
@app.route('/blocklist', methods=['GET'])
def get_blocklist():
    return jsonify({'blocked_ips': get_blocked_ips()})

# ── ADD IP to block list ──
@app.route('/block', methods=['POST'])
def block_ip():
    data = request.json
    ip = data.get('ip', '').strip()
    if not ip:
        return jsonify({'error': 'No IP provided'}), 400

    ips = get_blocked_ips()
    if ip not in ips:
        ips.append(ip)
        save_blocked_ips(ips)
        print(f"🚫 Blocked IP: {ip}")
        return jsonify({'success': True, 'message': f'{ip} blocked', 'blocked_ips': ips})
    return jsonify({'success': False, 'message': f'{ip} already blocked'})

# ── REMOVE IP from block list ──
@app.route('/unblock', methods=['POST'])
def unblock_ip():
    data = request.json
    ip = data.get('ip', '').strip()
    if not ip:
        return jsonify({'error': 'No IP provided'}), 400

    ips = get_blocked_ips()
    if ip in ips:
        ips.remove(ip)
        save_blocked_ips(ips)
        print(f"✅ Unblocked IP: {ip}")
        return jsonify({'success': True, 'message': f'{ip} unblocked', 'blocked_ips': ips})
    return jsonify({'success': False, 'message': f'{ip} not in blocklist'})

if __name__ == '__main__':
    print("🚀 NetVision AI Server starting...")
    print(f"📋 Blocklist: {get_blocked_ips()}")
    app.run(host='localhost', port=5000, debug=False)
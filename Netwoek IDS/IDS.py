# IDS Setup Script (Python)

import os
import subprocess
import json
import time

class NetworkIDS:
    def __init__(self, interface='eth0'):
        self.interface = interface
        self.snort_rules = '/etc/snort/rules/local.rules'
        self.snort_conf = '/etc/snort/snort.conf'
        
    def install_snort(self):
        """Install Snort package"""
        print("Installing Snort...")
        subprocess.run(['apt-get', 'update'])
        subprocess.run(['apt-get', 'install', '-y', 'snort'])
        
    def configure_rules(self):
        """Create custom Snort rules"""
        rules = [
            'alert tcp any any -> $HOME_NET any (msg:"Suspicious TCP"; sid:1000001;)',
            'alert udp any any -> $HOME_NET any (msg:"UDP Flood"; sid:1000002; threshold:type limit, track by_src, count 10, seconds 60;)'
        ]
        
        with open(self.snort_rules, 'w') as f:
            f.write('\n'.join(rules))
        print(f"Created {len(rules)} rules in {self.snort_rules}")
    
    def start_monitoring(self):
        """Start Snort in monitor mode"""
        cmd = ['snort', '-i', self.interface, '-c', self.snort_conf]
        process = subprocess.Popen(cmd)
        print(f"Snort started on interface {self.interface}")
        return process
    
    def block_ip(self, ip):
        """Block IP using iptables"""
        cmd = ['iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP']
        subprocess.run(cmd)
        print(f"Blocked IP: {ip}")
    
    def monitor_alerts(self, callback=None):
        """Monitor logs and trigger callbacks"""
        log_path = '/var/log/snort/alert'
        last_size = 0
        
        while True:
            try:
                if os.path.exists(log_path):
                    size = os.path.getsize(log_path)
                    if size > last_size:
                        with open(log_path, 'r') as f:
                            f.seek(last_size)
                            for line in f:
                                data = json.loads(line.strip())
                                if callback:
                                    callback(data)
                                # Auto-block suspicious IPs
                                if 'src_ip' in data and data['severity'] >= 3:
                                    self.block_ip(data['src_ip'])
                        last_size = size
            except Exception as e:
                print(f"Error monitoring logs: {e}")
            
            time.sleep(1)

# Usage example
if __name__ == "__main__":
    ids = NetworkIDS('eth0')
    
    # Setup
    ids.install_snort()
    ids.configure_rules()
    
    # Start monitoring
    process = ids.start_monitoring()
    
    # Monitor alerts
    def handle_alert(alert):
        print(f"Alert detected: {alert}")
    
    ids.monitor_alerts(handle_alert)
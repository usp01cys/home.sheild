"""Local network inventory for networks the user owns or is authorised to assess."""
import ipaddress, json, platform, re, socket, subprocess, threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

PORTS = {
 21:('FTP',True,'Avoid plain-text FTP; disable it if not needed.'),22:('SSH',False,'Use key authentication and keep it updated.'),
 23:('Telnet',True,'Insecure remote login; disable it.'),80:('HTTP',False,'Use HTTPS for websites and admin panels.'),
 135:('MS RPC',True,'Restrict Windows RPC with the firewall.'),139:('NetBIOS',True,'Restrict legacy file sharing.'),443:('HTTPS',False,'Encrypted web service.'),
 445:('SMB',True,'Restrict file sharing to trusted local devices.'),3389:('RDP',True,'Restrict remote desktop; use strong authentication.'),
 3306:('MySQL',True,'Do not expose databases to untrusted networks.'),5900:('VNC',True,'Restrict remote desktop access.')}
IP_RE=re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
MAC_RE=re.compile(r'(?i)(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}')
TRUSTED_FILE=Path(__file__).parent/'data'/'trusted.json'
LOCK=threading.Lock()

def norm_mac(mac):
    mac=mac.strip().lower().replace('-',':')
    if not re.fullmatch(r'(?:[0-9a-f]{2}:){5}[0-9a-f]{2}',mac): raise ValueError('Invalid MAC address. Example: aa:bb:cc:11:22:33')
    return mac

def load_trusted():
    try:
        d=json.loads(TRUSTED_FILE.read_text(encoding='utf-8')); return d if isinstance(d,dict) else {}
    except (OSError,json.JSONDecodeError): return {}
def save(d):
    TRUSTED_FILE.parent.mkdir(parents=True,exist_ok=True); TRUSTED_FILE.write_text(json.dumps(d,indent=2),encoding='utf-8')
def add_trusted(mac,name):
    with LOCK:
        d=load_trusted(); d[norm_mac(mac)]=(name or '').strip()[:60] or 'Device'; save(d)
def remove_trusted(mac):
    with LOCK:
        d=load_trusted(); d.pop(norm_mac(mac),None); save(d)

def local_network():
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
    try: s.connect(('192.0.2.1',80)); ip=s.getsockname()[0]
    except OSError: ip='192.168.1.10'
    finally: s.close()
    # A conservative /24 default; users can edit this to match their router subnet.
    return str(ipaddress.ip_network(ip+'/24',strict=False))
def validate_network(value):
    try: net=ipaddress.ip_network((value or '').strip(),strict=False)
    except ValueError: raise ValueError('Enter a valid network, e.g. 192.168.1.0/24.')
    if net.version!=4 or not net.is_private or net.is_loopback: raise ValueError('Only private IPv4 networks are allowed.')
    if net.prefixlen<24: raise ValueError('For safety and speed, scan /24 or smaller networks only (up to 254 addresses).')
    return net

def ping(ip):
    if platform.system()=='Windows': cmd=['ping','-n','1','-w','650',ip]
    else: cmd=['ping','-c','1','-W','1',ip]
    try: return subprocess.run(cmd,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=3).returncode==0
    except (OSError,subprocess.TimeoutExpired): return False

def mac_table():
    commands=[['arp','-a']]
    if platform.system()!='Windows': commands.append(['ip','neigh'])
    output=''
    for cmd in commands:
        try:
            p=subprocess.run(cmd,capture_output=True,text=True,timeout=5,errors='ignore'); output+='\n'+p.stdout
        except (OSError,subprocess.TimeoutExpired): pass
    result={}
    for line in output.splitlines():
        ip=IP_RE.search(line); mac=MAC_RE.search(line)
        if ip and mac:
            try: result[str(ipaddress.ip_address(ip.group()))]=norm_mac(mac.group())
            except ValueError: pass
    return result

def check_port(ip,port):
    try:
        with socket.create_connection((ip,port),timeout=.25): return True
    except OSError: return False
def open_ports(ip):
    with ThreadPoolExecutor(max_workers=12) as pool:
        return [p for p,ok in zip(PORTS,pool.map(lambda p:check_port(ip,p),PORTS)) if ok]

def run_scan(network,progress):
    hosts=[str(h) for h in network.hosts()]; alive=[]
    # Populate ARP cache first, then combine ping responses with ARP observations.
    with ThreadPoolExecutor(max_workers=64) as pool:
        futures={pool.submit(ping,h):h for h in hosts}
        for i,f in enumerate(as_completed(futures),1):
            try:
                if f.result(): alive.append(futures[f])
            except Exception: pass
            progress('discovering',i,len(hosts))
    macs=mac_table()
    for ip in hosts:
        if ip in macs and ip not in alive: alive.append(ip)
    alive.sort(key=ipaddress.ip_address)
    trusted=load_trusted(); devices=[]
    for i,ip in enumerate(alive,1):
        progress('ports',i-1,len(alive) or 1)
        mac=macs.get(ip); ports=open_ports(ip)
        status='no_mac' if not mac else ('trusted' if mac in trusted else 'unknown')
        devices.append({'ip':ip,'mac':mac,'name':trusted.get(mac),'status':status,
          'ports':[{'port':p,'service':PORTS[p][0],'risky':PORTS[p][1],'advice':PORTS[p][2]} for p in ports]})
    progress('ports',len(alive),len(alive) or 1)
    return devices

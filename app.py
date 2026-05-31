import streamlit as st
import pandas as pd
import nmap

# Pengaturan halaman web
st.set_page_config(page_title="NetScan Lab", layout="wide")

st.title("Scanner Kerentanan Jaringan Lab")
st.write("Aplikasi pemetaan port dan layanan terbuka untuk analisis keamanan (Kelompok 2).")

# Layout Input
st.subheader("Target Scanning 2")
col1, col2 = st.columns([3, 1])

with col1:
    # Menggunakan 127.0.0.1 (localhost) untuk testing aman di Codespaces
    target_ip = st.text_input("Masukkan IP Address (Contoh: 127.0.0.1 atau scanme.nmap.org)")

with col2:
    st.write("") 
    st.write("")
    scan_button = st.button("Mulai Scan")

# Fungsi Utama Nmap
def run_nmap_scan(ip):
    nm = nmap.PortScanner()
    # Argumen -sV untuk mendeteksi versi layanan, -T4 untuk mempercepat proses
    nm.scan(hosts=ip, arguments='-sV -T4 -p 21,22,23,80,443,8080') 
    
    scan_results = []
    
    # Looping untuk mengambil data dari output Nmap yang kompleks
    for host in nm.all_hosts():
        for proto in nm[host].all_protocols():
            lport = nm[host][proto].keys()
            for port in sorted(lport):
                service = nm[host][proto][port]['name']
                state = nm[host][proto][port]['state']
                version = nm[host][proto][port]['version']
                
                # Logika deteksi kerentanan sederhana
                if port in [21, 23]:
                    status_kerentanan = "Rentan (Layanan Lama)"
                else:
                    status_kerentanan = "Aman / Evaluasi Lanjut"
                
                scan_results.append({
                    "IP Address": host,
                    "Port": str(port),
                    "Service": f"{service} {version}".strip(),
                    "Status Port": state,
                    "Kerentanan": status_kerentanan
                })
    return scan_results

# Logika saat tombol ditekan
if scan_button:
    if target_ip:
        with st.spinner(f"Mesin Nmap sedang memindai {target_ip}... (Proses ini butuh beberapa detik)"):
            try:
                results = run_nmap_scan(target_ip)
                st.success("Scanning Selesai!")
                
                if results:
                    df = pd.DataFrame(results)
                    st.subheader("Hasil Pemetaan Nyata:")
                    st.dataframe(df, use_container_width=True)
                else:
                    st.info("Tidak ada port yang terbuka, atau target menolak *ping*.")
            except Exception as e:
                st.error(f"Terjadi kesalahan: {e}. Pastikan Nmap sudah terinstal di terminal.")
    else:
        st.warning("Harap masukkan IP Address terlebih dahulu!")
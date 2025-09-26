package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// made by smexy and chatgpt real shit yk

// configure this part correctly or just block everything its up2u
var (
	logFilePath    = filepath.Join(".", "suspicious_ips.log")
	excludeIPs     = []string{"0.0.0.0", "0.0.0.0", "0.0.0.0"} // server ip / ur ip / anything else
	detectedIPs    = make(map[string]bool)
	packetCount    = make(map[string]uint64)    // Total packet count per IP
	packetPerSec   = make(map[string]uint64)    // Packet count per second for each IP
	lastSeen       = make(map[string]time.Time) // Track the last time a packet was seen for each IP
	bytesPerSecond = make(map[string]uint64)    // Data usage in bytes per second for each IP
	ppsThreshold   = uint64(300)                // Packets per second threshold
	totalThreshold = uint64(300)                // Total packets threshold
	mbpsThreshold  = float64(10)                // Mbps threshold (10 Mbps)
	resetInterval  = time.Minute                // Reset interval for total tracking
	packetsPerIP   = uint64(3)                  // Packets per IP threshold (newly added)
	mu             sync.Mutex                   // Mutex to protect shared resources
)

func execCommand(command string) (string, error) {
	cmd := exec.Command("bash", "-c", command)
	output, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("error executing command: %s", err)
	}
	return string(output), nil
}

func logIP(ip, protocol, status, reason, tcpFlag string) {
	logMessage := fmt.Sprintf("[Contaigo] Blocked IP: %s - Protocol: %s - Status: %s - Reason: %s", ip, protocol, status, reason)
	if protocol == "TCP" {
		logMessage += fmt.Sprintf(" - TCP Flag: %s", tcpFlag)
	}
	logMessage += "\n"

	file, err := os.OpenFile(logFilePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Printf("Error opening log file: %s\n", err)
		return
	}
	defer file.Close()

	_, err = file.WriteString(logMessage)
	if err != nil {
		fmt.Printf("Error writing to log file: %s\n", err)
	}
}

func blockIP(ip, protocol, reason, tcpFlag string) {
	go func() {
		_, err := execCommand(fmt.Sprintf("sudo iptables -A INPUT -s %s -j DROP", ip))
		if err != nil {
			fmt.Printf("Error blocking IP %s: %s\n", ip, err)
			return
		}
		logIP(ip, protocol, "Blocked", reason, tcpFlag)
		fmt.Printf("\x1b[38;5;231maddress\033[34;1m:\x1b[38;5;231m %s \033[34;1m- \x1b[38;5;231mProtocol\033[34;1m: %s \033[34;1m- \x1b[38;5;231mReason\033[34;1m:\x1b[38;5;231m %s", ip, protocol, reason)
		if protocol == "TCP" {
			fmt.Printf(" - TCP Flag: %s\n", tcpFlag)
		} else {
			fmt.Println()
		}
	}()
}

func unblockIP(ip, protocol string) {
	_, err := execCommand(fmt.Sprintf("sudo iptables -D INPUT -s %s -j DROP", ip))
	if err != nil {
		fmt.Printf("Error unblocking IP %s: %s\n", ip, err)
		return
	}
	logIP(ip, protocol, "Unblocked", "Manual unblocking", "")
	fmt.Printf("Unblocked IP: %s - info: %s\n", ip, protocol)
}

func unblockAllIPs() {
	mu.Lock()
	defer mu.Unlock()

	for ip := range detectedIPs {
		unblockIP(ip, "Manual unblocking")
		delete(detectedIPs, ip)
	}
}

func isExcludedIP(ip string) bool {
	for _, excluded := range excludeIPs {
		if ip == excluded {
			return true
		}
	}
	return false
}

func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

func bytesToMbps(bytes uint64) float64 {
	return (float64(bytes) * 8) / 1e6
}

func parseTrafficOutput(output, protocol string) {
	scanner := bufio.NewScanner(strings.NewReader(output))
	for scanner.Scan() {
		line := strings.Fields(scanner.Text())
		if len(line) < 6 || line[3] == "" || line[4] == "" {
			continue
		}

		ipPort := line[4]
		ip := strings.Split(ipPort, ":")[0]

		if !isValidIP(ip) || isExcludedIP(ip) {
			continue
		}

		tcpFlag := ""
		if protocol == "TCP" {
			tcpFlag = line[5]
		}

		mu.Lock()

		dataSize := uint64(len(scanner.Text()))
		bytesPerSecond[ip] += dataSize

		packetCount[ip]++

		now := time.Now()
		if lastSeen[ip].IsZero() || now.Sub(lastSeen[ip]) >= time.Second {
			lastSeen[ip] = now
			packetPerSec[ip] = 0
			bytesPerSecond[ip] = 0
		}
		packetPerSec[ip]++

		if packetCount[ip] > packetsPerIP {
			if !detectedIPs[ip] && !isExcludedIP(ip) {
				detectedIPs[ip] = true
				reason := fmt.Sprintf("Packets-per-ip (%d packets)", packetCount[ip])
				mu.Unlock()
				blockIP(ip, protocol, reason, tcpFlag)
				continue
			}
		}

		mbps := bytesToMbps(bytesPerSecond[ip])
		if mbps > mbpsThreshold {
			if !detectedIPs[ip] && !isExcludedIP(ip) {
				detectedIPs[ip] = true
				reason := fmt.Sprintf("High Mbps detected (%.2f Mbps)", mbps)
				mu.Unlock()
				blockIP(ip, protocol, reason, tcpFlag)
				continue
			}
		}

		if packetPerSec[ip] > ppsThreshold {
			if !detectedIPs[ip] && !isExcludedIP(ip) {
				detectedIPs[ip] = true
				reason := fmt.Sprintf("High PPS detected (%d packets/second)", packetPerSec[ip])
				mu.Unlock()
				blockIP(ip, protocol, reason, tcpFlag)
				continue
			}
		}

		if packetCount[ip] > totalThreshold {
			if !detectedIPs[ip] && !isExcludedIP(ip) {
				detectedIPs[ip] = true
				reason := fmt.Sprintf("High PPS detected (%d packets)", packetCount[ip])
				mu.Unlock()
				blockIP(ip, protocol, reason, tcpFlag)
				continue
			}
		}
		mu.Unlock()
	}
	if err := scanner.Err(); err != nil {
		fmt.Printf("Error parsing traffic output: %s\n", err)
	}
}

func monitorTraffic() {
	var wg sync.WaitGroup

	monitorProtocol := func(protocol, command string) {
		defer wg.Done()
		output, err := execCommand(command)
		if err != nil {
			fmt.Printf("Error monitoring %s traffic: %s\n", protocol, err)
			return
		}
		parseTrafficOutput(output, protocol)
	}

	wg.Add(2)
	go monitorProtocol("TCP", "sudo netstat -nt")
	go monitorProtocol("UDP", "sudo netstat -nu")

	wg.Wait()
}

func startMonitoring() {
	fmt.Println("\x1b[38;5;231mMonitoring \033[34;1mTCP \x1b[38;5;231mand \033[34;1mUDP \x1b[38;5;231mConnections")
	fmt.Println("\x1b[38;5;231mMitigation Periods\033[34;1m: \033[34;1m[1800\033[34;1m]\x1b[38;5;231m (s\x1b[38;5;231m)")
	fmt.Println("\x1b[38;5;231mPPS\033[34;1m-\x1b[38;5;231mTrigger\033[34;1m: \033[34;1m[3\033[34;1m]\x1b[38;5;231m packets per ip")
	fmt.Println("\x1b[38;5;231mPPS\033[34;1m-\x1b[38;5;231mTrigger\033[34;1m: \033[34;1m[300\033[34;1m]\x1b[38;5;231m packets per second")
	fmt.Println("\x1b[38;5;231mMbps\033[34;1m-\x1b[38;5;231mTrigger\033[34;1m: \033[34;1m[10\033[34;1m]\x1b[38;5;231m Mbps ")

	for range time.Tick(4 * time.Second) {
		monitorTraffic()
	}
}

func resetCounts() {
	for range time.Tick(resetInterval) {
		mu.Lock()
		for ip := range packetCount {
			packetCount[ip] = 0
			packetPerSec[ip] = 0
			bytesPerSecond[ip] = 0
		}
		mu.Unlock()
	}
}

func periodicUnblockIPs() {
	ticker := time.NewTicker(1800 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		unblockAllIPs()
	}
}

func main() {
	go startMonitoring()
	go resetCounts()
	go periodicUnblockIPs()

	select {}
}

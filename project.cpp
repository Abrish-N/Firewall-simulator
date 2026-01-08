#include <iostream>
#include <cstring>
#include <cstdlib>
#include <ctime>

using namespace std;

// ---------- STRUCTURES ----------
struct IP {
    char address[20];
};

struct Protocol {
    char name[10];
};

struct Rule {
    int id;
    char ip[20];
    int port;
    char protocol[10];
    char action[10]; // ALLOW or BLOCK
};

struct Packet {
    char srcIP[20];
    char dstIP[20];
    int port;
    char protocol[10];
};

// ---------- GLOBAL DATABASES ----------
IP ipDB[10] = {
    {"192.168.1.10"},
    {"10.0.0.5"},
    {"172.16.0.8"},
    {"8.8.8.8"}
};

Protocol protoDB[3] = {
    {"TCP"},
    {"UDP"},
    {"ICMP"}
};

Rule ruleDB[20] = {
    {1, "192.168.1.10", 80,  "TCP", "ALLOW"},
    {2, "10.0.0.5",     443, "TCP", "BLOCK"},
    {3, "172.16.0.8",   21,  "TCP", "BLOCK"}
};

int ipCount = 4;
int ruleCount = 3;
int intrusionCount = 0;

// ---------- DISPLAY FUNCTIONS ----------
void showIPs() {
    cout << "\n==== IP DATABASE (Format: xxx.xxx.xxx.xxx) ====\n";
    for (int i = 0; i < ipCount; i++) {
        cout << (i + 1) << ". " << ipDB[i].address << endl;
    }
}

void showProtocols() {
    cout << "\n==== AVAILABLE PROTOCOLS ====\n";
    for (int i = 0; i < 3; i++) {
        cout << (i + 1) << ". " << protoDB[i].name << endl;
    }
}

void showRules() {
    cout << "\n==== FIREWALL RULES ====\n";
    for (int i = 0; i < ruleCount; i++) {
        cout << ruleDB[i].id << ". "
             << ruleDB[i].ip << "  "
             << "Port: " << ruleDB[i].port << "  "
             << ruleDB[i].protocol << "  ->  "
             << ruleDB[i].action << endl;
    }
}

// ---------- ADD FUNCTIONS ----------
void addIP() {
    if (ipCount >= 10) {
        cout << "IP Database Full!\n";
        return;
    }
    cout << "\nEnter new IP in the format xxx.xxx.xxx.xxx (e.g., 192.168.1.20): ";
    cin >> ipDB[ipCount].address;
    ipCount++;
    cout << "IP added successfully.\n";
    showIPs(); // Display after adding
}

void addRule() {
    if (ruleCount >= 20) {
        cout << "Rule Database Full!\n";
        return;
    }

    Rule &r = ruleDB[ruleCount];
    r.id = ruleCount + 1;

    cout << "\nEnter Destination IP (must match existing IPs): ";
    cin >> r.ip;
    bool ipValid = false;
    for (int i = 0; i < ipCount; i++) {
        if (strcmp(r.ip, ipDB[i].address) == 0) {
            ipValid = true;
            break;
        }
    }
    if (!ipValid) {
        cout << " Invalid IP! It must exist in IP database.\n";
        return;
    }

    cout << "Enter Port (1-65535): ";
    cin >> r.port;
    if (r.port < 1 || r.port > 65535) {
        cout << " Invalid Port! Must be 1-65535.\n";
        return;
    }

    cout << "Enter Protocol (TCP/UDP/ICMP): ";
    cin >> r.protocol;
    bool protoValid = false;
    for (int i = 0; i < 3; i++) {
        if (strcmp(r.protocol, protoDB[i].name) == 0) {
            protoValid = true;
            break;
        }
    }
    if (!protoValid) {
        cout << " Invalid Protocol! Must be TCP, UDP, or ICMP.\n";
        return;
    }

    cout << "Action (ALLOW/BLOCK): ";
    cin >> r.action;
    if (strcmp(r.action, "ALLOW") != 0 && strcmp(r.action, "BLOCK") != 0) {
        cout << " Invalid Action! Must be ALLOW or BLOCK.\n";
        return;
    }

    ruleCount++;
    cout << "Rule added successfully.\n";
    showRules(); // Display after adding
}

// ---------- FIREWALL ENGINE + ALERT ----------
bool checkPacket(Packet p) {
    for (int i = 0; i < ruleCount; i++) {
        bool ipMatch = strcmp(ruleDB[i].ip, p.dstIP) == 0;
        bool portMatch = ruleDB[i].port == p.port;
        bool protoMatch = strcmp(ruleDB[i].protocol, p.protocol) == 0;

        if (ipMatch && portMatch && protoMatch) {
            if (strcmp(ruleDB[i].action, "ALLOW") == 0) {
                return true;
            } else {
                intrusionCount++;
                cout << "\n SECURITY ALERT \n";
                cout << "Blocked access attempt detected!\n";
                cout << "Source IP: " << p.srcIP << endl;
                cout << "Destination IP: " << p.dstIP << endl;
                cout << "Port: " << p.port << endl;
                cout << "Protocol: " << p.protocol << endl;
                return false;
            }
        }
    }
    // Packet does not match any rule -> strict mode block
    intrusionCount++;
    cout << "\n SECURITY ALERT \n";
    cout << "Blocked access attempt to unknown destination!\n";
    cout << "Source IP: " << p.srcIP << endl;
    cout << "Destination IP: " << p.dstIP << endl;
    cout << "Port: " << p.port << endl;
    cout << "Protocol: " << p.protocol << endl;
    return false;
}

// ---------- MANUAL PACKET TEST ----------
void manualPacket() {
    Packet p;
    cout << "\nEnter packet details in the following format:\n";

    cout << "Source IP (must exist in IP database): ";
    cin >> p.srcIP;
    bool srcValid = false;
    for (int i = 0; i < ipCount; i++) {
        if (strcmp(p.srcIP, ipDB[i].address) == 0) {
            srcValid = true;
            break;
        }
    }
    if (!srcValid) {
        cout << " Invalid Source IP!\n";
        return;
    }

    cout << "Destination IP (must exist in IP database): ";
    cin >> p.dstIP;
    bool dstValid = false;
    for (int i = 0; i < ipCount; i++) {
        if (strcmp(p.dstIP, ipDB[i].address) == 0) {
            dstValid = true;
            break;
        }
    }
    if (!dstValid) {
        cout << " Invalid Destination IP!\n";
        return;
    }

    cout << "Port (1-65535): ";
    cin >> p.port;
    if (p.port < 1 || p.port > 65535) {
        cout << " Invalid Port!\n";
        return;
    }

    cout << "Protocol (TCP/UDP/ICMP): ";
    cin >> p.protocol;
    bool protoValid = false;
    for (int i = 0; i < 3; i++) {
        if (strcmp(p.protocol, protoDB[i].name) == 0) {
            protoValid = true;
            break;
        }
    }
    if (!protoValid) {
        cout << " Invalid Protocol!\n";
        return;
    }

    bool allowed = checkPacket(p);
    cout << "\n==== TRAFFIC RESULT ====\n";
    cout << (allowed ? "\U0001F44D Packet ALLOWED\n" : "Packet BLOCKED\n");
    
}

// ---------- RANDOM TRAFFIC SIMULATION ----------
void randomTraffic() {
    Packet p;
    strcpy(p.srcIP, ipDB[rand() % ipCount].address);
    strcpy(p.dstIP, ipDB[rand() % ipCount].address);
    p.port = (rand() % 65535) + 1;
    strcpy(p.protocol, protoDB[rand() % 3].name);

    cout << "\n==== RANDOM SIMULATED TRAFFIC ====\n";
    cout << "Source IP: " << p.srcIP << endl;
    cout << "Destination IP: " << p.dstIP << endl;
    cout << "Port: " << p.port << endl;
    cout << "Protocol: " << p.protocol << endl;

    bool allowed = checkPacket(p);
    cout << "\n==== TRAFFIC RESULT ====\n";
    cout << (allowed ? "Packet ALLOWED\n" : "Packet BLOCKED\n");
}

// ---------- MAIN MENU ----------
int main() {
    srand(time(0));
    int choice;

    do {
        cout << "\n================ FIREWALL SIMULATOR ================\n";
        cout << "1. View IP Database\n";
        cout << "2. View Protocols\n";
        cout << "3. View Firewall Rules\n";
        cout << "4. Add New IP\n";
        cout << "5. Add New Rule\n";
        cout << "6. Manual Packet Test\n";
        cout << "7. Generate Random Traffic\n";
        cout << "8. View Intrusion Attempts\n";
        cout << "0. Exit\n";
        cout << "Select Option: ";
        cin >> choice;

        switch (choice) {
            case 1: showIPs(); break;
            case 2: showProtocols(); break;
            case 3: showRules(); break;
            case 4: addIP(); break;
            case 5: addRule(); break;
            case 6: manualPacket(); break;
            case 7: randomTraffic(); break;
            case 8: cout << "\nTotal Intrusion Attempts: " << intrusionCount << endl; break;
            case 0: cout << "Exiting Firewall Simulator.\n"; break;
            default: cout << "Invalid option!\n"; break;
        }

    } while (choice != 0);

    return 0;
}
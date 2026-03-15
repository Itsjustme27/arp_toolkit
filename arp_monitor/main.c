#include <pcap.h>
#include <stdio.h>
#include <string.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>
#include <stdlib.h>

#define MAX_ENTRIES 256

struct arp_entry {
  char ip[INET_ADDRSTRLEN];
  uint8_t mac[6];
  int active;
};

// ARP header structure
struct arp_header {
  uint16_t hw_type;       // hardware type
  uint16_t proto_type;    // protocol type
  uint8_t hw_size;        // hardware size
  uint8_t proto_size;     // protocol size
  uint16_t opcode;    
  uint8_t sender_mac[6];
  uint8_t sender_ip[4];
  uint8_t target_mac[6];
  uint8_t target_ip[4];
};

void print_mac(uint8_t *mac) {
  printf("%02x:%02x:%02x:%02x:%02x:%02x",
          mac[0], mac[1], mac[2],
          mac[3], mac[4], mac[5]
         );
}

struct arp_entry arp_cache[MAX_ENTRIES];
int cache_count = 0;

int find_entry(const char *ip) {
  for (int i = 0; i < cache_count; i++) {
    if (arp_cache[i].active && strcmp(arp_cache[i].ip, ip) == 0)
      return i;
  }
  return -1;
}

// check and update cache
void check_arp_cache(const char *ip, uint8_t *mac) {
  int idx = find_entry(ip);

  if (idx == -1) {
    strncpy(arp_cache[cache_count].ip, ip, INET_ADDRSTRLEN);
    memcpy(arp_cache[cache_count].mac, mac, 6);
    arp_cache[cache_count].active = 1;
    cache_count++;
    return;
  }

  // existing entry — check if MAC changed
    if (memcmp(arp_cache[idx].mac, mac, 6) != 0) {
        
        // MAC CHANGED = POSSIBLE ARP SPOOF
        printf("\n[ALERT] POSSIBLE ARP SPOOF!\n");
        printf("   IP     : %s\n", ip);
        printf("   OLD MAC : ");
        for(int i=0;i<6;i++)
            printf("%02x%s", 
                   arp_cache[idx].mac[i],
                   i<5?":":"\n");
        printf("   NEW MAC : ");
        for(int i=0;i<6;i++)
            printf("%02x%s",
                   mac[i],
                   i<5?":":"\n");
        printf("   ACTION  : investigate!\n\n");

        // update cache with new MAC
        memcpy(arp_cache[idx].mac, mac, 6);
    }
}


void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
  struct arp_header *arp = (struct arp_header *)(packet + 14);

  uint16_t opcode = ntohs(arp->opcode);

  char sender_ip[INET_ADDRSTRLEN];
  char target_ip[INET_ADDRSTRLEN];
  inet_ntop(AF_INET, arp->sender_ip, sender_ip, INET_ADDRSTRLEN);
  inet_ntop(AF_INET, arp->target_ip, target_ip, INET_ADDRSTRLEN);

  if (opcode == 1) {
    // ARP Request
    printf("[REQUEST] ");
    print_mac(arp->sender_mac);
    printf(" (%s) -> who has %s?\n ", sender_ip, target_ip);
  } else if (opcode == 2) {
      // ARP REPLY
      printf("[REPLY] ");
      print_mac(arp->sender_mac);
      printf(" (%s) -> I am %s\n ", sender_ip, target_ip);
      check_arp_cache(sender_ip, arp->sender_mac);
  }

} 

int main() {
  char errbuf[PCAP_ERRBUF_SIZE];
  pcap_t *handle;

  handle = pcap_open_live("wlan0", 65535, 1, 1000, errbuf);

  if(!handle) {
    printf("Error: %s\n", errbuf);
    return 1;
  }

  // filter for ARP only
  struct bpf_program fp;
  pcap_compile(handle, &fp, "arp", 0, PCAP_NETMASK_UNKNOWN);
  pcap_setfilter(handle, &fp);

  printf("ARP Monitor started...\n");
  pcap_loop(handle, 0, packet_handler, NULL);

  pcap_close(handle);
  return 0;
}



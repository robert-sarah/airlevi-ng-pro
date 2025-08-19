CC = gcc
CXX = g++
CFLAGS = -Wall -Wextra -O2 -std=c99
CXXFLAGS = -Wall -Wextra -O2 -std=c++17
LDFLAGS = -lpcap -lpthread -lcrypto -lssl -lsqlite3 -lgps -ljson-c -lm

# Source directories
SRCDIR = src
INCDIR = include
OBJDIR = obj
BINDIR = bin

# Create directories
$(shell mkdir -p $(OBJDIR) $(BINDIR))

# Source files
COMMON_SOURCES = $(SRCDIR)/common/utils.c $(SRCDIR)/common/crypto.c $(SRCDIR)/common/ieee80211.c $(SRCDIR)/common/platform.c
AIRMON_SOURCES = $(SRCDIR)/airmon-levi.c $(COMMON_SOURCES)
AIRODUMP_SOURCES = $(SRCDIR)/airodump-levi.c $(COMMON_SOURCES)
AIREPLAY_SOURCES = $(SRCDIR)/aireplay-levi.c $(COMMON_SOURCES)
AIRCRACK_SOURCES = $(SRCDIR)/aircrack-levi.c $(COMMON_SOURCES)
AIRDECAP_SOURCES = $(SRCDIR)/airdecap-levi.c $(COMMON_SOURCES)
PACKETFORGE_SOURCES = $(SRCDIR)/packetforge-levi.c $(COMMON_SOURCES)
TURBO_SOURCES = $(SRCDIR)/airlevi-turbo.c $(COMMON_SOURCES)
ML_SOURCES = $(SRCDIR)/airlevi-ml.c $(COMMON_SOURCES)
CRACKENGINE_SOURCES = $(SRCDIR)/airlevi-crack-engine.c $(COMMON_SOURCES)
WARDRIVE_SOURCES = $(SRCDIR)/airlevi-wardrive.c $(COMMON_SOURCES)

# Additional advanced tools
ADVANCED_SOURCES = src/airlevi-web.c src/airlevi-bluetooth.c src/airlevi-enterprise.c src/airlevi-forensics.c src/airlevi-automation.c src/airlevi-api.c src/airlevi-iot.c src/airlevi-mobile.c src/airlevi-cloud.c
ADVANCED_OBJECTS = $(ADVANCED_SOURCES:.c=.o)
ADVANCED_TARGETS = airlevi-web airlevi-bluetooth airlevi-enterprise airlevi-forensics airlevi-automation airlevi-api airlevi-iot airlevi-mobile airlevi-cloud

# Object files
AIRMON_OBJECTS = $(AIRMON_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRODUMP_OBJECTS = $(AIRODUMP_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIREPLAY_OBJECTS = $(AIREPLAY_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRCRACK_OBJECTS = $(AIRCRACK_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRDECAP_OBJECTS = $(AIRDECAP_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
PACKETFORGE_OBJECTS = $(PACKETFORGE_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
TURBO_OBJECTS = $(TURBO_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
ML_OBJECTS = $(ML_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
CRACKENGINE_OBJECTS = $(CRACKENGINE_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
WARDRIVE_OBJECTS = $(WARDRIVE_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)

# Targets
TARGETS = $(BINDIR)/airmon-levi $(BINDIR)/airodump-levi $(BINDIR)/aireplay-levi \
          $(BINDIR)/aircrack-levi $(BINDIR)/airdecap-levi $(BINDIR)/packetforge-levi \
          $(BINDIR)/airlevi-turbo $(BINDIR)/airlevi-ml $(BINDIR)/airlevi-crack-engine \
          $(BINDIR)/airlevi-wardrive

.PHONY: all clean install

all: $(TARGETS)

$(BINDIR)/airmon-levi: $(AIRMON_OBJECTS)
	$(CC) $(AIRMON_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airodump-levi: $(AIRODUMP_OBJECTS)
	$(CC) $(AIRODUMP_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/aireplay-levi: $(AIREPLAY_OBJECTS)
	$(CC) $(AIREPLAY_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/aircrack-levi: $(AIRCRACK_OBJECTS)
	$(CC) $(AIRCRACK_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airdecap-levi: $(AIRDECAP_OBJECTS)
	$(CC) $(AIRDECAP_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/packetforge-levi: $(PACKETFORGE_OBJECTS)
	$(CC) $(PACKETFORGE_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airlevi-turbo: $(TURBO_OBJECTS)
	$(CC) $(TURBO_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airlevi-ml: $(ML_OBJECTS)
	$(CC) $(ML_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airlevi-crack-engine: $(CRACKENGINE_OBJECTS)
	$(CC) $(CRACKENGINE_OBJECTS) -o $@ $(LDFLAGS)

$(BINDIR)/airlevi-wardrive: $(WARDRIVE_OBJECTS)
	$(CC) $(WARDRIVE_OBJECTS) -o $@ $(LDFLAGS)

airlevi-forensics: $(SRCDIR)/airlevi-forensics.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lsqlite3 -lpcre -lz

airlevi-automation: $(SRCDIR)/airlevi-automation.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lsqlite3 -ljson-c -lcron

airlevi-api: $(SRCDIR)/airlevi-api.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lmicrohttpd -ljson-c -lsqlite3

airlevi-iot: $(SRCDIR)/airlevi-iot.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lsqlite3 -ljson-c -lzigbee -lzwave

airlevi-mobile: $(SRCDIR)/airlevi-mobile.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lmicrohttpd -ljson-c -lsqlite3 -lqrencode

airlevi-cloud: $(SRCDIR)/airlevi-cloud.c $(COMMON_OBJECTS)
	$(CC) $(CFLAGS) -o $@ $^ $(LDFLAGS) -lcurl -ljson-c -lsqlite3 -lssl -lcryptoevi-crack-engine

$(OBJDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

clean:
	rm -rf $(OBJDIR) $(BINDIR)

install: all
	cp $(TARGETS) $(ADVANCED_TARGETS) /usr/local/bin/
	cp scripts/*.sh /usr/local/bin/
	mkdir -p /usr/local/share/airlevi/
	cp README.md /usr/local/share/airlevi/
	mkdir -p /etc/airlevi/
	echo "# AirLevi-ng Configuration" > /etc/airlevi/airlevi.conf
	chmod +x /usr/local/bin/airmon-levi
	chmod +x /usr/local/bin/airodump-levi
	chmod +x /usr/local/bin/aireplay-levi
	chmod +x /usr/local/bin/aircrack-levi
	chmod +x /usr/local/bin/airdecap-levi
	chmod +x /usr/local/bin/packetforge-levi
	chmod +x /usr/local/bin/airlevi-turbo
	chmod +x /usr/local/bin/airlevi-ml
	chmod +x /usr/local/bin/airlevi-crack-engine
	chmod +x /usr/local/bin/airlevi-wardrive
	@echo "[+] AirLevi-ng Suite installed successfully!"
	@echo "[*] Run 'airmon-levi check' to verify installation"

CC = gcc
CXX = g++
CFLAGS = -Wall -Wextra -O2 -std=c99
CXXFLAGS = -Wall -Wextra -O2 -std=c++17
LDFLAGS = -lpcap -lpthread -lcrypto -lssl -lsqlite3 -lgps -ljson-c

# Source directories
SRCDIR = src
INCDIR = include
OBJDIR = obj
BINDIR = bin

# Create directories
$(shell mkdir -p $(OBJDIR) $(BINDIR))

# Source files
COMMON_SOURCES = $(SRCDIR)/common/utils.c $(SRCDIR)/common/crypto.c $(SRCDIR)/common/ieee80211.c
AIRMON_SOURCES = $(SRCDIR)/airmon-levi.c $(COMMON_SOURCES)
AIRODUMP_SOURCES = $(SRCDIR)/airodump-levi.c $(COMMON_SOURCES)
AIREPLAY_SOURCES = $(SRCDIR)/aireplay-levi.c $(COMMON_SOURCES)
AIRCRACK_SOURCES = $(SRCDIR)/aircrack-levi.c $(COMMON_SOURCES)
AIRDECAP_SOURCES = $(SRCDIR)/airdecap-levi.c $(COMMON_SOURCES)
PACKETFORGE_SOURCES = $(SRCDIR)/packetforge-levi.c $(COMMON_SOURCES)

# Object files
AIRMON_OBJECTS = $(AIRMON_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRODUMP_OBJECTS = $(AIRODUMP_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIREPLAY_OBJECTS = $(AIREPLAY_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRCRACK_OBJECTS = $(AIRCRACK_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
AIRDECAP_OBJECTS = $(AIRDECAP_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)
PACKETFORGE_OBJECTS = $(PACKETFORGE_SOURCES:$(SRCDIR)/%.c=$(OBJDIR)/%.o)

# Targets
TARGETS = $(BINDIR)/airmon-levi $(BINDIR)/airodump-levi $(BINDIR)/aireplay-levi \
          $(BINDIR)/aircrack-levi $(BINDIR)/airdecap-levi $(BINDIR)/packetforge-levi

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

$(OBJDIR)/%.o: $(SRCDIR)/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -I$(INCDIR) -c $< -o $@

clean:
	rm -rf $(OBJDIR) $(BINDIR)

install: all
	cp $(TARGETS) /usr/local/bin/
	chmod +x /usr/local/bin/airmon-levi
	chmod +x /usr/local/bin/airodump-levi
	chmod +x /usr/local/bin/aireplay-levi
	chmod +x /usr/local/bin/aircrack-levi
	chmod +x /usr/local/bin/airdecap-levi
	chmod +x /usr/local/bin/packetforge-levi

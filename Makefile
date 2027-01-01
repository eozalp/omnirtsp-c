CC ?= cc
CFLAGS ?= -std=c11 -O3 -Wall -Wextra -ffunction-sections -fdata-sections -Iinclude -Isrc

CORE_SRC = \
	src/platform.c \
	src/crypto.c \
	src/json_util.c \
	src/db.c \
	src/mp4_muxer.c \
	src/media_decoder.c \
	src/rtsp_client.c \
	src/motion.c \
	src/discovery.c \
	src/onvif_ptz.c \
	src/recorder.c \
	src/timeline.c \
	src/storage_sync.c \
	src/camera_node.c \
	src/hub_server.c \
	src/hub_ui.c \
	src/desktop_dock.c \
	src/qr_svg.c

# Auto-detect native production C libraries via pkg-config
ifeq ($(shell pkg-config --exists sqlite3 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_SQLITE3 $(shell pkg-config --cflags sqlite3)
	LDFLAGS += $(shell pkg-config --libs sqlite3)
endif
ifeq ($(shell pkg-config --exists libcurl 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_LIBCURL $(shell pkg-config --cflags libcurl)
	LDFLAGS += $(shell pkg-config --libs libcurl)
endif
ifeq ($(shell pkg-config --exists openssl 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_OPENSSL $(shell pkg-config --cflags openssl)
	LDFLAGS += $(shell pkg-config --libs openssl)
endif
ifeq ($(shell pkg-config --exists libssh2 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_LIBSSH2 $(shell pkg-config --cflags libssh2)
	LDFLAGS += $(shell pkg-config --libs libssh2)
endif
ifeq ($(shell pkg-config --exists libturbojpeg 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_TURBOJPEG $(shell pkg-config --cflags libturbojpeg)
	LDFLAGS += $(shell pkg-config --libs libturbojpeg)
endif
ifeq ($(shell pkg-config --exists libavcodec libavformat libswscale libavdevice libavutil 2>/dev/null && echo yes),yes)
	CFLAGS += -DOMNI_HAVE_FFMPEG $(shell pkg-config --cflags libavcodec libavformat libswscale libavdevice libavutil)
	LDFLAGS += $(shell pkg-config --libs libavcodec libavformat libswscale libavdevice libavutil)
endif

ifeq ($(OS),Windows_NT)
	TARGET = omnirtsp.exe
	TEST_TARGET = omnirtsp_tests.exe
	APP_LDFLAGS += -mwindows
	LDFLAGS += -Wl,--gc-sections -s -lws2_32 -liphlpapi -ladvapi32 -lmpr -lshell32 -luser32 -lgdi32
else
	TARGET = omnirtsp
	TEST_TARGET = omnirtsp_tests
	CFLAGS += -D_GNU_SOURCE -D_DEFAULT_SOURCE
	LDFLAGS += -Wl,--gc-sections -s -lpthread -lm
endif

all: $(TARGET)

$(TARGET): $(CORE_SRC) src/main.c
	$(CC) $(CFLAGS) -o $@ $(CORE_SRC) src/main.c $(APP_LDFLAGS) $(LDFLAGS) $(EXTRA_LDFLAGS)

test: $(TEST_TARGET)
	./$(TEST_TARGET)

$(TEST_TARGET): $(CORE_SRC) tests/test_suite.c
	$(CC) $(CFLAGS) -o $@ $(CORE_SRC) tests/test_suite.c $(LDFLAGS) $(EXTRA_LDFLAGS)

clean:
	rm -f omnirtsp omnirtsp.exe omnirtsp_tests omnirtsp_tests.exe

.PHONY: all test clean

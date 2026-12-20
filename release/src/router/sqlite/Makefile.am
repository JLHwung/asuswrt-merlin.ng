
# Same feature set as the 3.7.2 build (FTS3, RTREE, threadsafe, no loadable
# extensions). Hardening for database files from untrusted sources (minidlna's
# files.db lives on a LAN-writable share and is also read by lighttpd), as
# recommended by https://sqlite.org/security.html:
#  -DSQLITE_TRUSTED_SCHEMA=0: views/triggers/defaults in a database schema may
#   only call innocuous built-in functions, not application-defined ones.
#  -DSQLITE_ENABLE_OVERSIZE_CELL_CHECK: PRAGMA cell_size_check=ON by default.
# Defaults that keep 3.7.2 behaviour are left alone on purpose: double-quoted
# string literals stay accepted (SQLITE_DQS=3) and SQLITE_DBCONFIG_DEFENSIVE
# stays off (it would turn PRAGMA journal_mode=OFF, used by minidlna, into a no-op).
AM_CFLAGS = @THREADSAFE_FLAGS@ @DYNAMIC_EXTENSION_FLAGS@ -DSQLITE_ENABLE_FTS3 -DSQLITE_ENABLE_RTREE \
	-DSQLITE_TRUSTED_SCHEMA=0 -DSQLITE_ENABLE_OVERSIZE_CELL_CHECK

lib_LTLIBRARIES = libsqlite3.la
libsqlite3_la_SOURCES = sqlite3.c
libsqlite3_la_LDFLAGS = -no-undefined -version-info 8:6:8

bin_PROGRAMS = sqlite3
sqlite3_SOURCES = shell.c sqlite3.h
sqlite3_LDADD = $(top_builddir)/libsqlite3.la @READLINE_LIBS@
sqlite3_DEPENDENCIES = $(top_builddir)/libsqlite3.la

include_HEADERS = sqlite3.h sqlite3ext.h

EXTRA_DIST = sqlite3.pc sqlite3.1
pkgconfigdir = ${libdir}/pkgconfig
pkgconfig_DATA = sqlite3.pc

man_MANS = sqlite3.1

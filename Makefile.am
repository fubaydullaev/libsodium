ACLOCAL_AMFLAGS = -I m4

EXTRA_DIST = \
	autogen.sh \
	build.zig \
	build.zig.zon \
	ChangeLog \
	CITATION.cff \
	LICENSE \
	OZMST.md \
	LICENSE-OZMST-APACHE-2.0 \
	README.markdown \
	THANKS

SUBDIRS = \
	builds \
	dist-build \
	src \
	test

pkgconfigdir = $(libdir)/pkgconfig
pkgconfig_DATA = @PACKAGE_NAME@.pc

DISTCLEANFILES = $(pkgconfig_DATA)


EXTRA_DIST += \
	contrib/ozmst286/build.py \
	contrib/ozmst286/crypto_ozmst286.c \
	contrib/ozmst286/crypto_ozmst286.h \
	contrib/ozmst286/ozmst286_alg1.c \
	contrib/ozmst286/ozmst286_alg1.h \
	contrib/ozmst286/ozmst286_alg1_generate.c \
	contrib/ozmst286/ozmst286_alg1_generate.h \
	contrib/ozmst286/ozmst286_alg2.c \
	contrib/ozmst286/ozmst286_alg2.h \
	test/ozmst/LICENSE-BC-MIT.md \
	test/ozmst/ozmst270-aes-multiblock.vec \
	test/ozmst/ozmst270-alg1.vec \
	test/ozmst/ozmst270-mac-widths.vec \
	test/ozmst/ozmst270-mac32.vec \
	test/ozmst/ozmst270-modes.vec \
	test/ozmst/ozmst285-128-framed.vec \
	test/ozmst/ozmst285-128-kernel.vec \
	test/ozmst/ozmst285-alg1-explicit.vec \
	test/ozmst/ozmst285-checked-digest.vec \
	test/ozmst/ozmst285-functional-keys.vec \
	test/ozmst/ozmst285-r-source.vec \
	test/ozmst/ozmst286-alg1.vec \
	test/ozmst/ozmst286-domain-admissibility.vec \
	test/ozmst/ozmst286-domain-entropy-1024-256.vec \
	test/ozmst/ozmst286-domain-entropy-256-255.vec \
	test/ozmst/test_primitives.py \
	test/ozmst/test_signatures.py \
	contrib/ozmst-profile/profile_evidence.py \
	contrib/ozmst-profile/test_profile_evidence.py \
	contrib/ozmst-profile/README.md

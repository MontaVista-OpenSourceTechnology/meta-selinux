DESCRIPTION = "SELinux packagegroup with only packages required for basic operations"
LICENSE = "MIT"
LIC_FILES_CHKSUM = "file://${COMMON_LICENSE_DIR}/MIT;md5=0835ade698e0bcf8506ecda2f7b4f302"

PACKAGES = "\
	${PN} \
"

ALLOW_EMPTY:${PN} = True

RDEPENDS:${PN} = "\
	coreutils \
	libsepol \
	libselinux \
	libselinux-bin \
	libsemanage \
	policycoreutils-fixfiles \
	policycoreutils-secon \
	policycoreutils-semodule \
	policycoreutils-sestatus \
	policycoreutils-setfiles \
	selinux-autorelabel \
	${@bb.utils.contains('DISTRO_FEATURES', 'sysvinit', 'selinux-init', '', d)} \
	${@bb.utils.contains('DISTRO_FEATURES', 'sysvinit', 'selinux-labeldev', '', d)} \
	refpolicy \
"

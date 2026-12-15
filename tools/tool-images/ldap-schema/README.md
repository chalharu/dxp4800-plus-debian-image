# Vendored LDAP schema sources (slapd.conf format; converted to OLC at
# first provision with the image's own slaptest — deterministic, no
# network at runtime).
#
# Provenance (Debian forky, pinned — same versions as the LDAP image):
# - hdb.schema: Heimdal KDC LDAP-backend schema (krb5KDCEntry AUX,
#   krb5Principal AUX, krb5Key, ...), extracted from
#   heimdal-kdc_7.8.git20240113.1b4565a+dfsg-2_amd64.deb
#   (/etc/ldap/schema/hdb.schema). The smbk5pwd overlay's krb5 mode
#   REQUIRES this schema (it refuses to enable without the krb5KDCEntry
#   objectClass — Heimdal-only by construction).
# - samba.schema: Samba LDAP schema (sambaSamAccount et al — consumed by
#   the smbk5pwd overlay for the NT-hash sync and read by the Heimdal
#   hdb-ldap backend itself), extracted from
#   samba_4.25.3+dfsg-1_amd64.deb
#   (/usr/share/doc/samba/examples/LDAP/samba.schema).
#
# Do NOT hand-edit the schema bodies: re-extract from the pinned .debs
# when the versions move, so the bytes stay traceable to the packages.
# The password-policy schema is NOT vendored: the stock slapd registers
# it behind its ppolicy overlay at load (proven by the build smoke,
# which creates the default policy and reads back pwdChangedTime).

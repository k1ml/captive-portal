Certificate authority scripts from FreeRADIUS.

See https://www.freeradius.org/documentation/freeradius-server/4.0.0/troubleshooting/eap_certificates.html#_using_freeradiuss_provided_scripts_to_create_certificates
for full documentation.

Typically you would run the CA in the captive-portal Docker container (and on
its host), and copy the `ca.pem` to the FreeRADIUS server. You can use these
scripts to generate a server.pem/key for FreeRADIUS too, or any other mechanism
such as a publicly-issued certificate.

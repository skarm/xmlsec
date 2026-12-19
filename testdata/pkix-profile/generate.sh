#!/bin/sh
# Run in this directory. Only public certificates and signatures are retained.
set -eu
umask 077
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
for n in root issuer subca leaf; do
 openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc -subj "/DC=org/DC=example/CN=$n" -keyout "$work/$n.key" -out "$work/$n.csr"
done
issue(){
 openssl x509 -req -in "$work/$1.csr" -CA "$work/$2.pem" -CAkey "$work/$2.key" -days 10000 -set_serial "$3" -extfile "$work/config" -extensions "$4" -out "$work/$5.pem"
 openssl x509 -in "$work/$5.pem" -outform DER -out "$5.der"
}
cp profile.cnf "$work/config"
openssl x509 -req -in "$work/root.csr" -signkey "$work/root.key" -days 11000 -set_serial 1 -extfile profile.cnf -extensions root -out "$work/root.pem"
openssl x509 -in "$work/root.pem" -outform DER -out root.der
issue issuer root 2 issuer issuer
issue leaf issuer 3 leaf leaf
sed 's/mail.example.org/mail.blocked.example.org/' profile.cnf > "$work/config"
issue leaf issuer 4 leaf excluded
sed 's/1\.2\.3\.4/1.2.3.5/g' profile.cnf > "$work/config"
issue leaf issuer 5 leaf wrongpolicy
cp profile.cnf "$work/config"
issue subca issuer 6 issuer subca
issue leaf subca 7 leaf toolong
printf 'CMS\000signed\r\ncontent' > content.bin
for digest in sha256 sha384 sha512; do
 openssl cms -sign -binary -md "$digest" -signer "$work/leaf.pem" -inkey "$work/leaf.key" -certfile "$work/issuer.pem" -cades -keyid -in content.bin -outform DER -out "$digest.cms"
done

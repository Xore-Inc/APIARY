#!/usr/bin/perl
# cape-dhcp.pl — DHCP for the CAPE guest from inside the internal macvlan
# (#4049). Runs as sbx-cape-dhcp (10.40.50.3) from the INetSim image, which
# already has Perl; core modules only.
#
# Why not the host's dnsmasq: Docker turns br_netfilter on host-wide
# (bridge-nf-call-iptables=1, and it cannot be turned off per bridge), and a
# broadcast DHCP request that crosses virbr-cape to a host socket arrives at
# firewalld's input with no conntrack entry, which firewalld drops as
# `ct state invalid` before any zone rule (seen 2026-11-29; notrack did not
# help). Serving DHCP from the macvlan side keeps the host out of it entirely:
# the guest reaches nothing on the host but CAPE's result server.
#
# Deliberately tiny: one MAC-pinned reservation, every reply broadcast (the
# client has no address yet and this needs no raw socket), DISCOVER -> OFFER,
# REQUEST -> ACK or NAK, INFORM -> ACK. Anything else, and any other MAC, is
# logged and ignored. Parses only fixed header fields and the options it needs.
#
# Environment: DHCP_MAC DHCP_IP DHCP_MASK DHCP_ROUTER DHCP_DNS DHCP_SERVER DHCP_LEASE

use strict;
use warnings;
use IO::Socket::INET;
use Socket qw(inet_aton inet_ntoa pack_sockaddr_in INADDR_BROADCAST);

my %cfg = map { $_ => ($ENV{"DHCP_$_"} // die "DHCP_$_ is not set\n") } qw(MAC IP MASK ROUTER DNS SERVER LEASE);
(my $want_hex = lc $cfg{MAC}) =~ s/://g;
$want_hex =~ /^[0-9a-f]{12}$/ or die "DHCP_MAC is not a MAC address\n";
my $want = pack("H12", $want_hex);
$cfg{LEASE} =~ /^\d+$/ or die "DHCP_LEASE is not a number\n";

$| = 1;
# Receive on the wildcard address (broadcasts arrive there). Send from the
# server address: Linux routes 255.255.255.255 only from a bound source when
# there is no default route, and this container has none (internal network).
my $rx = IO::Socket::INET->new(LocalAddr => '0.0.0.0', LocalPort => 67, Proto => 'udp', ReuseAddr => 1)
  or die "bind 0.0.0.0:67: $!\n";
my $tx = IO::Socket::INET->new(LocalAddr => $cfg{SERVER}, LocalPort => 67, Proto => 'udp', ReuseAddr => 1, Broadcast => 1)
  or die "bind $cfg{SERVER}:67: $!\n";
print "cape-dhcp: $cfg{MAC} -> $cfg{IP}/$cfg{MASK} router $cfg{ROUTER} dns $cfg{DNS} lease $cfg{LEASE}s, server $cfg{SERVER}\n";

my @name = ('', 'DISCOVER', 'OFFER', 'REQUEST', 'DECLINE', 'ACK', 'NAK', 'RELEASE', 'INFORM');

while (1) {
  my $buf = '';
  defined $rx->recv($buf, 1500) or next;
  next if length($buf) < 240 || substr($buf, 236, 4) ne "\x63\x82\x53\x63";
  my ($op, $htype, $hlen, undef, $xid, undef, undef, $ciaddr) = unpack('C4 N n n a4', $buf);
  next unless $op == 1 && $htype == 1 && $hlen == 6;
  my $chaddr = substr($buf, 28, 6);
  my %opt;
  my $i = 240;
  while ($i < length($buf)) {
    my $code = ord(substr($buf, $i, 1));
    last if $code == 255;
    if ($code == 0) { $i++; next }
    last if $i + 1 >= length($buf);
    my $len = ord(substr($buf, $i + 1, 1));
    last if $i + 2 + $len > length($buf);
    $opt{$code} = substr($buf, $i + 2, $len);
    $i += 2 + $len;
  }
  my $type = defined $opt{53} && length($opt{53}) == 1 ? ord($opt{53}) : 0;
  my $seen = join(':', unpack('(H2)6', $chaddr));
  if ($chaddr ne $want) {
    print "ignored $name[$type] from $seen: no reservation\n" if $type >= 1 && $type <= 8;
    next;
  }
  my ($reply, $yiaddr) = (0, inet_aton($cfg{IP}));
  if ($type == 1) {
    $reply = 2;
  } elsif ($type == 3) {
    my $server_id = defined $opt{54} && length($opt{54}) == 4 ? inet_ntoa($opt{54}) : $cfg{SERVER};
    next if $server_id ne $cfg{SERVER};
    my $requested = defined $opt{50} && length($opt{50}) == 4 ? inet_ntoa($opt{50})
                  : $ciaddr ne "\0\0\0\0" ? inet_ntoa($ciaddr) : $cfg{IP};
    $reply = $requested eq $cfg{IP} ? 5 : 6;
  } elsif ($type == 8) {
    ($reply, $yiaddr) = (5, "\0\0\0\0");
  } else {
    print "$name[$type] from $seen\n" if $type >= 1 && $type <= 8;
    next;
  }
  $yiaddr = "\0\0\0\0" if $reply == 6;
  my $packet = pack('C4 N n n a4 a4 a4 a4 a16 a64 a128', 2, 1, 6, 0, $xid, 0, 0x8000,
    ($type == 8 ? $ciaddr : "\0\0\0\0"), $yiaddr, inet_aton($cfg{SERVER}), "\0\0\0\0", $chaddr, '', '');
  $packet .= "\x63\x82\x53\x63";
  $packet .= pack('CCC', 53, 1, $reply) . pack('CC', 54, 4) . inet_aton($cfg{SERVER});
  if ($reply != 6) {
    $packet .= pack('CCN', 51, 4, $cfg{LEASE}) if $type != 8;
    $packet .= pack('CC', 1, 4) . inet_aton($cfg{MASK});
    $packet .= pack('CC', 3, 4) . inet_aton($cfg{ROUTER});
    $packet .= pack('CC', 6, 4) . inet_aton($cfg{DNS});
  }
  $packet .= pack('C', 255);
  $tx->send($packet, 0, pack_sockaddr_in(68, INADDR_BROADCAST)) or print "send failed: $!\n";
  print "$name[$type] from $seen -> $name[$reply] ", ($reply == 6 ? '' : $cfg{IP}), "\n";
}

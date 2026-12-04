#!/usr/bin/perl
# dns-burst.pl: send a burst of DNS queries (A and PTR, UDP or TCP) to 127.0.0.1 from several
# workers and print "<answered> <sent>". Runs inside the INetSim image (Net::DNS is there),
# used by image-smoke.sh (#4363).
#   dns-burst.pl <total> <workers> <udp|tcp>
use strict;
use warnings;
use Net::DNS;

my ($total, $workers, $proto) = @ARGV;
die "usage: dns-burst.pl <total> <workers> <udp|tcp>\n" unless $total && $workers && $proto;
my $per = int($total / $workers);
pipe(my $rd, my $wr) or die "pipe: $!";
my @kids;
for my $w (1 .. $workers) {
    my $pid = fork;
    die "fork: $!" unless defined $pid;
    if (!$pid) {
        close $rd;
        my $res = Net::DNS::Resolver->new(
            nameservers => ['127.0.0.1'], usevc => ($proto eq 'tcp' ? 1 : 0),
            udp_timeout => 3, tcp_timeout => 3, retry => 1, retrans => 1,
        );
        my $ok = 0;
        for my $i (1 .. $per) {
            my $reply = $i % 2 ? $res->query("$i.$w.41.16.172.in-addr.arpa", 'PTR') : $res->query("host$i-$w.burst.example", 'A');
            $ok++ if $reply;
        }
        print {$wr} "$ok\n";
        exit 0;
    }
    push @kids, $pid;
}
close $wr;
my $answered = 0;
$answered += $_ while defined($_ = <$rd>);
waitpid($_, 0) for @kids;
print $answered, " ", $per * $workers, "\n";

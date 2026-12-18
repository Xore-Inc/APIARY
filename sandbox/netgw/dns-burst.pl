#!/usr/bin/perl
# dns-burst.pl: send a burst of DNS queries (A and PTR, UDP or TCP) to 127.0.0.1 from several
# workers and print "<answered> <sent>". Runs inside the INetSim image (Net::DNS is there),
# used by image-smoke.sh (#4363).
#   dns-burst.pl <total> <workers> <udp|tcp|flood>
# udp and tcp wait for each answer before the next query. flood (#4646) does not: each worker
# sends its share of PTR queries over UDP 2 ms apart, the way a guest's burst of reverse lookups
# arrives, then collects the answers for 15 s. A flood is for the resolver's limits, not its
# answer rate: the socket buffer may drop queries a client would retry.
use strict;
use warnings;
use Net::DNS;
use IO::Select;
use IO::Socket::IP;
use Time::HiRes ();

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
        if ($proto eq 'flood') {
            my $s = IO::Socket::IP->new(PeerAddr => '127.0.0.1', PeerPort => 53, Proto => 'udp')
                or die "socket: $!";
            for my $i (1 .. $per) {
                my $q = Net::DNS::Packet->new("$i.$w.42.16.172.in-addr.arpa", 'PTR');
                $q->header->id($i);
                $s->send($q->data);
                Time::HiRes::sleep(0.002);
            }
            my $sel = IO::Select->new($s);
            my %got;
            my $end = time + 15;
            while (time < $end && keys(%got) < $per) {
                next unless $sel->can_read(1);
                my $buf;
                $s->recv($buf, 4096);
                my $reply = Net::DNS::Packet->new(\$buf) or next;
                $got{ $reply->header->id } = 1;
            }
            print {$wr} scalar(keys %got), "\n";
            exit 0;
        }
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

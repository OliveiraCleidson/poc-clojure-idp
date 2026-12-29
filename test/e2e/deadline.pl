#!/usr/bin/env perl
# Uso: deadline.pl <segundos> comando...
# Executa em grupo de processos próprio e o encerra no prazo, em sinal ou ao terminar (sem órfãos).
use strict;
use warnings;

my $limit = shift;
my $pid = fork() // die "fork: $!";
if (!$pid) { setpgrp(0, 0); exec { $ARGV[0] } @ARGV; exit 127 }
setpgrp($pid, $pid);
# DEADLINE_GRACE: segundos para o filho terminar o que está fazendo após o TERM, antes do KILL (padrão: 2).
sub stop {
    kill 'TERM', -$pid;
    my $grace = $ENV{DEADLINE_GRACE};
    if ($grace) {
        for (1 .. 10 * $grace) { last if waitpid($pid, 1) != 0; select undef, undef, undef, 0.1 }
    }
    else { sleep 2 }
    kill 'KILL', -$pid;
}
$SIG{$_} = sub { stop(); exit 130 } for qw(INT TERM HUP);
$SIG{ALRM} = sub { print STDERR "prazo de ${limit}s excedido: $ARGV[0]\n"; stop(); exit 124 };
alarm $limit;
waitpid $pid, 0;
my $status = $?;
alarm 0;
kill 'KILL', -$pid;
exit(($status & 127) ? 128 + ($status & 127) : $status >> 8);

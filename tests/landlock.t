#!/usr/bin/env perl
BEGIN {
	# add current source dir to the include-path
	# we need this for make distcheck
	(my $srcdir = $0) =~ s,/[^/]+$,/,;
	unshift @INC, $srcdir;
}

use strict;
use IO::Socket;
use File::Path qw(make_path);
use Test::More;
use LightyTest;

my $tf = LightyTest->new();
my $t;

if ($^O ne "linux") {
	plan skip_all => "Landlock is a feature of Linux";
}

my $dir = $tf->{TESTDIR}."/tmp/lighttpd";
my $errorlog = "$dir/logs/lighttpd.error.log";
make_path("$dir/logs", "$dir/landlock/allowed", "$dir/landlock/other",
          "$dir/landlock/upload");
foreach my $f ("allowed/index.txt", "other/index.txt") {
	open(my $fh, '>', "$dir/landlock/$f") || die "open: $!";
	print $fh "$f\n";
	close($fh);
}
unlink("$dir/landlock/allowed/link.txt");
symlink("$dir/landlock/other/index.txt", "$dir/landlock/allowed/link.txt")
  || die "symlink: $!";
unlink($errorlog);

$tf->{CONFIGFILE} = 'landlock.conf';
if ($tf->start_proc != 0) {
	plan tests => 1;
	fail("Starting lighttpd");
	die();
}

# lighttpd starts and ignores server.landlock-paths if Landlock is missing
# from the running kernel or from the system headers used to build lighttpd
my $unavailable = 0;
if (open(my $fh, '<', $errorlog)) {
	$unavailable = grep { /Landlock is not available/ } <$fh>;
	close($fh);
}
if ($unavailable) {
	$tf->stop_proc;
	plan skip_all => "Landlock is not available";
}

plan tests => 6;

$t->{REQUEST}  = ( <<EOF
GET /index.txt HTTP/1.0
EOF
 );
$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.0', 'HTTP-Status' => 200, 'HTTP-Content' => "allowed/index.txt\n" } ];
ok($tf->handle_http($t) == 0, 'file in a listed directory');

$t->{REQUEST}  = ( <<EOF
GET /other/index.txt HTTP/1.0
EOF
 );
$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.0', 'HTTP-Status' => 403 } ];
ok($tf->handle_http($t) == 0, 'file in a directory which is not listed');

$t->{REQUEST}  = ( <<EOF
GET /link.txt HTTP/1.0
EOF
 );
$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.0', 'HTTP-Status' => 403 } ];
ok($tf->handle_http($t) == 0, 'symlink to a file which is not listed');

# log files are created in the directory of the log file when cycling logs
ok(rename("$dir/logs/lighttpd.access.log", "$dir/logs/lighttpd.access.log.1"),
   'rename access log');
kill('HUP', $tf->{LIGHTTPD_PID});
for (my $i = 0; $i < 50 && !-e "$dir/logs/lighttpd.access.log"; ++$i) {
	select(undef, undef, undef, 0.1);
}
ok(-e "$dir/logs/lighttpd.access.log", 'access log created by cycling logs');

ok($tf->stop_proc == 0, "Stopping lighttpd");

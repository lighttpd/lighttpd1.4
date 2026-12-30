#!/usr/bin/env perl
BEGIN {
	# add current source dir to the include-path
	# we need this for make distcheck
	(my $srcdir = $0) =~ s,/[^/]+$,/,;
	unshift @INC, $srcdir;
}

use strict;
use Test::More tests => 7;
use LightyTest;

my $tf = LightyTest->new();
my $t;

my $mod_webdav = $tf->{MODULES_PATH}.'/mod_webdav.so';

SKIP: {
	skip "mod_webdav not built", 7 unless -f $mod_webdav;

	# create writable dir for webdav PUT targets
	# (tests/prepare.sh creates the rest of the docroot)
	my $davdir =
	  $tf->{TESTDIR}.'/tmp/lighttpd/servers/www.example.org/pages/dav';
	mkdir($davdir) unless -d $davdir;

	$tf->{CONFIGFILE} = 'webdav.conf';
	ok($tf->start_proc == 0, "Starting lighttpd with $tf->{CONFIGFILE}") or die();

	## PUT to create a file

	$t->{REQUEST}  = ( <<EOF
PUT /dav/put-range.txt HTTP/1.1
Host: www.example.org
Connection: close
Content-Length: 11

hello world
EOF
 );
	$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.1', 'HTTP-Status' => 201 } ];
	ok($tf->handle_http($t) == 0, 'PUT to create file') or ($tf->stop_proc, die());

	## partial PUT with a request body (Content-Range)

	$t->{REQUEST}  = ( <<EOF
PUT /dav/put-range.txt HTTP/1.1
Host: www.example.org
Connection: close
Content-Range: bytes 6-
Content-Length: 5

WORLD
EOF
 );
	$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.1', 'HTTP-Status' => 204 } ];
	ok($tf->handle_http($t) == 0, 'partial PUT with request body');

	## partial PUT with an empty request body (Content-Length: 0)
	## (regression: NULL pointer dereference in mod_webdav_put_range
	##  when request body queue is empty)

	$t->{REQUEST}  = ( <<EOF
PUT /dav/put-range.txt HTTP/1.1
Host: www.example.org
Connection: close
Content-Range: bytes 0-
Content-Length: 0

EOF
 );
	$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.1', 'HTTP-Status' => 204 } ];
	ok($tf->handle_http($t) == 0, 'partial PUT with empty request body');

	## partial PUT with an empty chunked request body

	$t->{REQUEST}  = ( <<EOF
PUT /dav/put-range.txt HTTP/1.1
Host: www.example.org
Connection: close
Content-Range: bytes 0-
Transfer-Encoding: chunked

0

EOF
 );
	$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.1', 'HTTP-Status' => 204 } ];
	ok($tf->handle_http($t) == 0, 'partial PUT with empty chunked request body');

	## verify file contents (and that lighttpd is still running)

	$t->{REQUEST}  = ( <<EOF
GET /dav/put-range.txt HTTP/1.1
Host: www.example.org
Connection: close
EOF
 );
	$t->{RESPONSE} = [ { 'HTTP-Protocol' => 'HTTP/1.1', 'HTTP-Status' => 200, 'HTTP-Content' => 'hello WORLD' } ];
	ok($tf->handle_http($t) == 0, 'GET contents after partial PUTs');

	ok($tf->stop_proc == 0, "Stopping lighttpd");
}

exit 0;

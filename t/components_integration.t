#!/usr/bin/perl

use strict;
use warnings;
use Test::More;
use File::Basename qw(dirname);
use Cwd qw(abs_path);

my $root = dirname(dirname(abs_path(__FILE__)));
our $mepath = $root;

package FakeHeaders;
sub new { bless {}, shift }
sub content_type { return 'text/html' }

package FakeResponse;
sub new {
    my ($class, $status, $content) = @_;
    return bless { status => $status, content => $content }, $class;
}
sub status_line { return $_[0]{status} }
sub decoded_content { return $_[0]{content} }
sub headers { return FakeHeaders->new }

package FakeUA;
sub new {
    my ($class, $version) = @_;
    return bless { version => $version }, $class;
}
sub requests_redirectable { return }
sub get {
    my ($self, $url) = @_;
    if ($url =~ m{/components/com_rpl/?$}) {
        return FakeResponse->new('200 OK', '<html><title>RPL</title></html>');
    }
    if ($url =~ m{/components/com_rpl/rpl\.xml$}) {
        return FakeResponse->new(
            '200 OK',
            qq{<extension type="component" version="$self->{version}"><version>$self->{version}</version></extension>},
        );
    }
    return FakeResponse->new('404 Not Found', '');
}

package main;

our ($target, $components, $amtf, $ua);
my @reported;
sub dprint { return }
sub tprint { push @reported, $_[0] }
sub fprint { push @reported, $_[0] }

$ua = FakeUA->new('8.9.2');
$target = 'http://example.test';
$components = 1;
$amtf = 0;

do "$root/exploit/components.pl";
die $@ if $@;

my $output = join("\n", @reported);
like($output, qr/Installed version : 8\.9\.2/, 'component version is detected');
like($output, qr/CVE mapping for com_rpl version 8\.9\.2/, 'mapping section is added to the existing report text');
like($output, qr/CVE-2015-7715.*confidence: high/s, 'mapped CVE and confidence are reported');
like($output, qr/basis: affected range >= 8\.9\.2, < 8\.9\.5/, 'range basis is reported');
like($output, qr/source: https:\/\/nvd\.nist\.gov/, 'mapping source is reported');

done_testing();

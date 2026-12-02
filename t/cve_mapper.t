#!/usr/bin/perl

use strict;
use warnings;
use Test::More;
use File::Basename qw(dirname);
use Cwd qw(abs_path);
use File::Spec;

my $root = dirname(dirname(abs_path(__FILE__)));
our $mepath;
$main::mepath = $root;
do "$root/core/cve_mapper.pl";
die $@ if $@;

subtest 'version comparison handles release and pre-release forms' => sub {
    ok(cve_version_compare('1.0.1', '1.0.2') < 0, '1.0.1 is below 1.0.2');
    ok(cve_version_compare('1.0.1b', '1.0.1') > 0, 'letter suffix sorts above its base release');
    ok(cve_version_compare('1.0.1b', '1.0.2') < 0, 'letter suffix stays below the next release');
    ok(cve_version_compare('2.5.0-RC1', '2.5.0') < 0, 'release candidate sorts below release');
    ok(cve_version_compare('3.9.6', '3.9.6.0') == 0, 'missing trailing components compare as zero');
};

subtest 'introduced/fixed component range matches and reports basis' => sub {
    my $mapping = cve_map_component('com_rpl', '8.9.2');
    is($mapping->{status}, 'matched', '8.9.2 is inside the affected range');
    is(scalar @{ $mapping->{matched} }, 1, 'one CVE matched');
    is($mapping->{matched}[0]{cve}, 'CVE-2015-7715', 'expected CVE');
    is($mapping->{matched}[0]{confidence}, 'high', 'explicit two-sided range is high confidence');

    my $text = cve_format_mapping('com_rpl', '8.9.2', $mapping);
    like($text, qr/affected range >= 8\.9\.2, < 8\.9\.5/, 'range is shown');
    like($text, qr/8\.9\.2 >= 8\.9\.2 .*yes/, 'inclusive lower boundary is shown as a match');
    like($text, qr/8\.9\.2 < 8\.9\.5 .*yes/, 'upper comparison is shown as a match');
    like($text, qr/source: https:\/\/nvd\.nist\.gov/, 'evidence source is shown');
};

subtest 'fixed boundary is exclusive and explains the rejection' => sub {
    my $mapping = cve_map_component('com_rpl', '8.9.5');
    is($mapping->{status}, 'no_match', '8.9.5 is not vulnerable');
    is(scalar @{ $mapping->{matched} }, 0, 'no CVE matched');

    my $text = cve_format_mapping('com_rpl', '8.9.5', $mapping);
    like($text, qr/no CVE matched/, 'no-match decision is explicit');
    like($text, qr/CVE-2015-7715/, 'the boundary CVE is identified');
    like($text, qr/8\.9\.5.*exclusive.*does not apply/, 'boundary reason is explicit');
};

subtest 'fixed-version-only component class yields medium confidence' => sub {
    my $mapping = cve_map_component('com_helpdeskpro', '1.3.9');
    is($mapping->{status}, 'matched', '1.3.9 is below the fix');
    is(scalar @{ $mapping->{matched} }, 5, 'all five CVEs in the advisory match');
    is($mapping->{matched}[0]{confidence}, 'medium', 'one-sided range is medium confidence');

    my $fixed = cve_map_component('com_helpdeskpro', '1.4.0');
    is($fixed->{status}, 'no_match', 'fixed release is not vulnerable');
    like(
        cve_format_mapping('com_helpdeskpro', '1.4.0', $fixed),
        qr/1\.4\.0.*exclusive.*does not apply/,
        'fixed boundary is explained',
    );
};

subtest 'component with disjoint CVE ranges selects only the matching range' => sub {
    my $old = cve_map_component('com_zhyandexmap', '6.1.1.0');
    is($old->{status}, 'matched', 'old branch matches');
    is_deeply([map { $_->{cve} } @{ $old->{matched} }], ['CVE-2017-15966'], 'only the old CVE matches');

    my $new = cve_map_component('com_zhyandexmap', '6.2.1.0');
    is($new->{status}, 'matched', 'new branch matches');
    is_deeply([map { $_->{cve} } @{ $new->{matched} }], ['CVE-2018-6604'], 'only the new CVE matches');

    my $between = cve_map_component('com_zhyandexmap', '6.2.0');
    is($between->{status}, 'no_match', 'gap between the two ranges does not match');
};

subtest 'exact-version component matches only the affected release' => sub {
    my $affected = cve_map_component('com_k2', '2.8.0');
    is($affected->{status}, 'matched', '2.8.0 matches the exact affected release');
    is($affected->{matched}[0]{cve}, 'CVE-2018-17254', 'expected K2 CVE');
    is($affected->{matched}[0]{confidence}, 'medium', 'single exact release is medium confidence');

    my $fixed = cve_map_component('com_k2', '2.8.1');
    is($fixed->{status}, 'no_match', 'another release does not inherit an exact match');
};

subtest 'component names are normalized consistently' => sub {
    my $mapping = cve_map_component('RPL', '8.9.3');
    is($mapping->{status}, 'matched', 'bare and prefixed names resolve to the same component');
};

subtest 'unavailable version produces an explicit basis' => sub {
    my $mapping = cve_map_component('com_rpl', undef);
    is($mapping->{status}, 'version_unknown', 'version is unknown');
    like(cve_format_mapping('com_rpl', undef, $mapping), qr/version is unavailable.*cannot be evaluated/, 'reason is shown');
};

subtest 'JSON summary exposes confidence and basis for automation' => sub {
    my $mapping = cve_map_component('com_rpl', '8.9.2');
    my $summary = cve_mapping_summary($mapping);
    is($summary->{matches}[0]{cve}, 'CVE-2015-7715', 'summary contains CVE');
    is($summary->{matches}[0]{confidence}, 'high', 'summary contains confidence');
    ok(scalar @{ $summary->{matches}[0]{basis} }, 'summary contains comparison basis');
};

done_testing();

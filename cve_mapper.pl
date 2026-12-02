#!/usr/bin/perl

use strict;
use warnings;
use FindBin;

$main::mepath = $FindBin::Bin;
do "$main::mepath/core/cve_mapper.pl";
die $@ if $@;

exit JoomScan::CVE::run_cli(@ARGV);

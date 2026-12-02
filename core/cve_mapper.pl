#!/usr/bin/perl
#
# Version-range to CVE mapping for JoomScan.
#
# The matcher is deliberately dependency-free.  It understands the version
# syntax used by Joomla core and extensions (for example 3.9.6, 1.0.1b,
# 2.5.0-RC1 and 4.x) and produces a human-readable basis for every decision.

use strict;
use warnings;
no warnings 'redefine';
use File::Basename ();
use Cwd ();

package JoomScan::CVE;

our $LOADED = 0;
our $DEFAULT_DB;
our @CACHE;

my %CONFIDENCE = (
    high   => 0.95,
    medium => 0.75,
    low    => 0.50,
    none   => 0.00,
);

my %OP_WORD = (
    ge => 'at or above',
    gt => 'above',
    le => 'at or below',
    lt => 'below',
    eq => 'equal to',
);

my %OP_SYMBOL = (
    ge => '>=',
    gt => '>',
    le => '<=',
    lt => '<',
    eq => '=',
);

sub _trim {
    my ($value) = @_;
    return '' unless defined $value;
    $value =~ s/^\s+|\s+$//g;
    return $value;
}

sub _module_db_path {
    my $here = File::Basename::dirname(Cwd::abs_path(__FILE__));
    return "$here/../exploit/db/cve_map.txt";
}

sub cve_db_path {
    my $path = $main::mepath ? "$main::mepath/exploit/db/cve_map.txt" : _module_db_path();
    return $path;
}

sub normalize_component {
    my ($component) = @_;
    my $name = lc _trim($component);
    return '' unless length $name;
    $name =~ s/^joomla!?\s+//;
    $name =~ s/\s+\([^)]*\)\s*$//;
    $name =~ s/\.(?:xml|php|zip|tar|gz)$//;
    $name =~ s/^(?:com|mod|plg|tpl|lib)_//;
    $name =~ s/[^a-z0-9]+//g;
    return $name;
}

sub _component_aliases {
    my ($component) = @_;
    my @raw = split /\s*[,;]\s*/, _trim($component);
    my @aliases;
    for my $item (@raw) {
        my $normal = normalize_component($item);
        push @aliases, $normal if length $normal;
    }
    return @aliases;
}

sub _parse_version_parts {
    my ($raw) = @_;
    return undef unless defined $raw;

    my $text = _trim($raw);
    return undef unless length $text;
    return undef if $text eq '-' || $text eq '*';

    $text =~ s/^\s*(?:joomla!?|joomla|version)\s*//i;
    $text =~ s/^v(?=\d)//i;
    $text =~ s/\([^)]*\)//g;
    $text =~ s/[_~]/./g;

    my @tokens = split /[.\-\+\s]+/, $text;
    my @parts;
    for my $token (@tokens) {
        next if $token eq '';

        if ($token =~ /^(\d+)([a-zA-Z]*)$/) {
            push @parts, int($1);
            my $suffix = lc($2);
            next unless length $suffix;

            if ($suffix =~ /^([a-z])$/) {
                push @parts, ord($1) - 96;
            }
            elsif ($suffix =~ /^(?:alpha|a)(\d*)$/) {
                push @parts, -4, int($1 || 0);
            }
            elsif ($suffix =~ /^(?:beta|b)(\d*)$/) {
                push @parts, -3, int($1 || 0);
            }
            elsif ($suffix =~ /^(?:rc)(\d*)$/) {
                push @parts, -2, int($1 || 0);
            }
            elsif ($suffix =~ /^(?:pre|preview)(\d*)$/) {
                push @parts, -1, int($1 || 0);
            }
            else {
                push @parts, -5;
            }
        }
        elsif ($token =~ /^(alpha|beta|rc|pre|preview|dev|snapshot)(\d*)$/i) {
            my $word = lc($1);
            my $rank = $word eq 'alpha' ? -4
                     : $word eq 'beta'  ? -3
                     : $word eq 'rc'    ? -2
                     : $word eq 'pre'   ? -1
                     : $word eq 'preview' ? -1
                     : -5;
            push @parts, $rank, int($2 || 0);
        }
        elsif ($token =~ /^[xX\*]$/) {
            last;
        }
        else {
            push @parts, -5;
        }
    }

    return undef unless @parts;
    return \@parts;
}

sub parse_version {
    my ($raw) = @_;
    my $parts = _parse_version_parts($raw);
    return undef unless $parts;
    return {
        original => $raw,
        parts    => $parts,
    };
}

sub version_compare {
    my ($left, $right) = @_;
    my $left_parsed  = ref($left)  eq 'HASH' ? $left  : parse_version($left);
    my $right_parsed = ref($right) eq 'HASH' ? $right : parse_version($right);
    return undef unless $left_parsed && $right_parsed;

    my @left_parts  = @{ $left_parsed->{parts} };
    my @right_parts = @{ $right_parsed->{parts} };
    my $length = @left_parts > @right_parts ? @left_parts : @right_parts;

    for (my $index = 0; $index < $length; $index++) {
        my $left_part  = $index < @left_parts  ? $left_parts[$index]  : 0;
        my $right_part = $index < @right_parts ? $right_parts[$index] : 0;
        return 1  if $left_part > $right_part;
        return -1 if $left_part < $right_part;
    }
    return 0;
}

sub cve_version_compare {
    return version_compare(@_);
}

sub _wildcard_regex {
    my ($version) = @_;
    my $pattern = _trim($version);
    $pattern =~ s/[xX\*]/\\d+/g;
    return qr/^$pattern(?:\D|$)/;
}

sub parse_range {
    my ($expression) = @_;
    my $text = _trim($expression);
    my @conditions;
    return \@conditions if !length $text || $text eq '*' || lc($text) eq 'any';

    $text =~ s/≥/>=/g;
    $text =~ s/≤/<=/g;
    $text =~ s/[–—]/ - /g;
    $text =~ s/\b(?:between|from)\b//ig;
    $text =~ s/\s+(?=(?:>=|=>|<=|=<|>|<|=|eq\b|ge\b|le\b|gt\b|lt\b))/,/gi;

    if ($text =~ /^\s*([\[\(])\s*([^,]+?)\s*,\s*([^\]\)]+?)\s*([\]\)])\s*$/) {
        my ($open, $low, $high, $close) = ($1, $2, $3, $4);
        push @conditions, { op => $open eq '[' ? 'ge' : 'gt', version => _trim($low) }
            if length _trim($low);
        push @conditions, { op => $close eq ']' ? 'le' : 'lt', version => _trim($high) }
            if length _trim($high);
    }
    else {
        my @parts = split /\s*(?:,|&&|;|\band\b)\s*/i, $text;
        for my $part (@parts) {
            $part = _trim($part);
            next unless length $part;

            if ($part =~ /^(>=|=>|<=|=<|>|<|=|==|eq|ge|le|gt|lt)\s*(.+)$/i) {
                my $operator = lc($1);
                my $version  = _trim($2);
                $operator = 'ge' if $operator eq '>=' || $operator eq '=>';
                $operator = 'le' if $operator eq '<=' || $operator eq '=<';
                $operator = 'gt' if $operator eq '>';
                $operator = 'lt' if $operator eq '<';
                $operator = 'eq' if $operator eq '=' || $operator eq '==';
                push @conditions, { op => $operator, version => $version }
                    if length $version;
            }
            elsif ($part =~ /^(.+?)\s+(?:to|through|\.\.|-)\s+(.+)$/i) {
                push @conditions, { op => 'ge', version => _trim($1) };
                push @conditions, { op => 'le', version => _trim($2) };
            }
            else {
                push @conditions, { op => 'eq', version => $part };
            }
        }
    }

    for my $condition (@conditions) {
        my $version = $condition->{version};
        $condition->{wildcard} = ($version =~ /[xX\*]/) ? 1 : 0;
        $condition->{parsed} = parse_version($version) unless $condition->{wildcard};
    }

    return \@conditions;
}

sub _evaluate_condition {
    my ($condition, $version, $parsed) = @_;
    my $operator  = $condition->{op};
    my $boundary  = $condition->{version};
    my $symbol    = $OP_SYMBOL{$operator} || $operator;
    my $word      = $OP_WORD{$operator} || $operator;
    my $comparison;

    if ($condition->{wildcard}) {
        my $regex = _wildcard_regex($boundary);
        my $matches = ($version =~ $regex) ? 1 : 0;
        my $result = $operator eq 'eq' ? $matches
                   : $operator eq 'le' ? ($matches || version_compare($parsed, $boundary) <= 0)
                   : $operator eq 'lt' ? (version_compare($parsed, $boundary) < 0)
                   : $matches;
        my $check = "$version $symbol $boundary ($word, wildcard): "
                  . ($result ? 'yes' : 'no');
        return ($result, $check, 0);
    }

    $comparison = version_compare($parsed, $condition->{parsed});
    if (!defined $comparison) {
        return (0, "$version $symbol $boundary ($word): cannot compare", 0);
    }

    my $result = $operator eq 'ge' ? ($comparison >= 0)
               : $operator eq 'gt' ? ($comparison > 0)
               : $operator eq 'le' ? ($comparison <= 0)
               : $operator eq 'lt' ? ($comparison < 0)
               : ($comparison == 0);

    my $check = "$version $symbol $boundary ($word): " . ($result ? 'yes' : 'no');
    my $on_boundary = $comparison == 0 ? 1 : 0;
    return ($result, $check, $on_boundary);
}

sub _evaluate_record {
    my ($record, $version, $parsed) = @_;
    my @checks;
    my @boundaries;
    my $matched = 1;

    for my $condition (@{ $record->{conditions} || [] }) {
        my ($result, $check, $on_boundary) = _evaluate_condition($condition, $version, $parsed);
        push @checks, $check;
        $matched &&= $result;
        if ($on_boundary) {
            my $op = $condition->{op};
            my $reason = $op eq 'eq'
                ? "detected $version equals the affected version boundary $condition->{version}; this exact boundary is inclusive"
                : ($op eq 'lt' || $op eq 'gt')
                ? "detected $version equals the $OP_WORD{$op} boundary $condition->{version}; this boundary is exclusive, so the range does not apply"
                : "detected $version equals the $OP_WORD{$op} boundary $condition->{version}; this boundary is inclusive";
            push @boundaries, {
                cve      => $record->{cve},
                condition => $condition,
                reason   => $reason,
            };
        }
    }

    return ($matched, \@checks, \@boundaries);
}

sub _confidence_details {
    my ($value) = @_;
    my $raw = lc _trim($value);
    if ($raw =~ /^\d+(?:\.\d+)?$/) {
        my $score = $raw > 1 ? $raw / 100 : $raw;
        my $label = $score >= 0.85 ? 'high' : $score >= 0.60 ? 'medium' : 'low';
        return ($label, $score);
    }
    return ('high',   $CONFIDENCE{high})   if $raw eq 'high'   || $raw eq 'confirmed';
    return ('medium', $CONFIDENCE{medium}) if $raw eq 'medium' || $raw eq 'probable';
    return ('low',    $CONFIDENCE{low})    if $raw eq 'low'    || $raw eq 'possible';
    return ('none',   $CONFIDENCE{none})   if $raw eq 'none';

    return ('low', $CONFIDENCE{low}) if length $raw;
    return ('medium', $CONFIDENCE{medium});
}

sub _default_confidence {
    my ($record) = @_;
    my @conditions = @{ $record->{conditions} || [] };
    return ('low', $CONFIDENCE{low}) unless @conditions;

    my $has_lower = grep { $_->{op} eq 'ge' || $_->{op} eq 'gt' } @conditions;
    my $has_upper = grep { $_->{op} eq 'le' || $_->{op} eq 'lt' } @conditions;

    return ('high', $CONFIDENCE{high})   if $has_lower && $has_upper;
    return ('medium', $CONFIDENCE{medium}) if $has_upper || $has_lower;
    return ('medium', $CONFIDENCE{medium}) if @conditions == 1 && $conditions[0]{op} eq 'eq';
    return ('low', $CONFIDENCE{low});
}

sub _record_from_fields {
    my (%fields) = @_;
    my $component = _trim($fields{component});
    my $cve       = uc _trim($fields{cve});
    return undef unless length $component && $cve =~ /^CVE-\d{4}-\d+$/;

    my $affected = _trim($fields{affected});
    if (!length $affected) {
        my $introduced = _trim($fields{introduced});
        my $fixed      = _trim($fields{fixed});
        if (length $introduced && $introduced ne '-' && length $fixed && $fixed ne '-') {
            $affected = ">= $introduced, < $fixed";
        }
        elsif (length $fixed && $fixed ne '-') {
            $affected = "< $fixed";
        }
        elsif (length $introduced && $introduced ne '-') {
            $affected = "<= $introduced";
        }
    }

    my @aliases = _component_aliases($component);
    my $record = {
        component       => $component,
        component_norm  => $aliases[0] || '',
        aliases         => \@aliases,
        cve             => $cve,
        affected        => $affected || '*',
        conditions      => parse_range($affected || '*'),
        source          => _trim($fields{source}),
        evidence        => _trim($fields{evidence}),
        title           => _trim($fields{title}),
        record_source   => _trim($fields{record_source}) || 'cve_map.txt',
        priority        => $fields{priority} || 2,
        line            => $fields{line},
    };

    my ($confidence, $score) = _confidence_details($fields{confidence});
    if (!length _trim($fields{confidence})) {
        ($confidence, $score) = _default_confidence($record);
    }
    $record->{confidence} = $confidence;
    $record->{confidence_score} = $score;
    return $record;
}

sub _parse_tsv_line {
    my ($line, $line_number) = @_;
    return () if $line =~ /^\s*(?:#|$)/;
    chomp $line;

    my @fields;
    if (index($line, '|') >= 0) {
        @fields = split /\|/, $line, -1;
    }
    elsif (index($line, "\t") >= 0) {
        @fields = split /\t/, $line, -1;
    }
    else {
        @fields = split /\s+/, $line, 7;
    }

    return () unless @fields >= 3;
    my $component = _trim($fields[0]);
    my $second    = _trim($fields[1]);
    return () if lc($component) eq 'component' && lc($second) eq 'cve';

    my @records;
    if ($second =~ /^CVE-/i) {
        my @cves = split /\s*,\s*/, $second;
        for my $cve (@cves) {
            my $record = _record_from_fields(
                component     => $component,
                cve           => $cve,
                affected      => $fields[2],
                confidence    => $fields[3],
                source        => $fields[4],
                evidence      => $fields[5],
                title         => $fields[6],
                record_source => 'cve_map.txt',
                priority      => 2,
                line          => $line_number,
            );
            push @records, $record if $record;
        }
    }
    elsif (@fields >= 4 && $fields[3] =~ /^CVE-/i) {
        my @cves = split /\s*,\s*/, $fields[3];
        for my $cve (@cves) {
            my $record = _record_from_fields(
                component     => $component,
                introduced    => $fields[1],
                fixed         => $fields[2],
                cve           => $cve,
                confidence    => $fields[4],
                source        => $fields[5],
                evidence      => $fields[6],
                title         => $fields[7],
                record_source => 'cve_map.txt',
                priority      => 2,
                line          => $line_number,
            );
            push @records, $record if $record;
        }
    }
    else {
        my $record = _record_from_fields(
            component     => $component,
            affected      => $fields[1],
            cve           => $fields[2],
            confidence    => $fields[3],
            source        => $fields[4],
            evidence      => $fields[5],
            title         => $fields[6],
            record_source => 'cve_map.txt',
            priority      => 2,
            line          => $line_number,
        );
        push @records, $record if $record;
    }
    return @records;
}

sub _load_mapping_file {
    my ($path) = @_;
    my @records;
    return @records unless defined $path && length $path && -f $path;

    open(my $handle, '<', $path) or return @records;
    my $line_number = 0;
    while (my $line = <$handle>) {
        $line_number++;
        push @records, _parse_tsv_line($line, $line_number);
    }
    close $handle;
    return @records;
}

sub _load_legacy_comvul {
    my ($path) = @_;
    my @records;
    return @records unless defined $path && length $path && -f $path;

    open(my $handle, '<', $path) or return @records;
    my $line_number = 0;
    while (my $line = <$handle>) {
        $line_number++;
        chomp $line;
        my @fields = $line =~ /\[(.*?)\]/g;
        next unless @fields >= 8;

        my ($title, $component, $date, $cves, $unused, $edb, $fixed, $version) = @fields[0 .. 7];
        next unless defined $cves && $cves =~ /\d/;
        next unless defined $component && $component =~ /\S/;

        my $affected;
        my $confidence;
        if ($fixed && $fixed ne '-' && $version && $version ne '-') {
            my $comparison = version_compare($version, $fixed);
            if (defined $comparison && $comparison < 0) {
                $affected   = ">= " . _trim($version) . ", < " . _trim($fixed);
                $confidence = 'medium';
            }
        }
        if (!defined $affected && $fixed && $fixed ne '-') {
            $affected   = "< " . _trim($fixed);
            $confidence = 'medium';
        }
        if (!defined $affected && $version && $version ne '-') {
            $affected   = "<= " . _trim($version);
            $confidence = 'low';
        }
        next unless defined $affected;

        for my $cve (split /\s*,\s*/, $cves) {
            $cve =~ s/^\s+|\s+$//g;
            next unless $cve =~ /^\d{4}-\d+$/;
            my $record = _record_from_fields(
                component     => "com_$component",
                cve           => "CVE-$cve",
                affected      => $affected,
                confidence    => $confidence,
                source        => "https://www.exploit-db.com/exploits/$edb",
                evidence      => "exploit-db entry for $title",
                title         => $title,
                record_source => 'comvul.txt',
                priority      => 1,
                line          => $line_number,
            );
            push @records, $record if $record;
        }
    }
    close $handle;
    return @records;
}

sub cve_load_db {
    my @arguments = @_;
    my %options;
    if (@arguments == 1 && ref($arguments[0]) eq 'HASH') {
        %options = %{ $arguments[0] };
    }
    elsif (@arguments == 1) {
        %options = (path => $arguments[0]);
    }
    else {
        %options = @arguments;
    }
    my $path = $options{path};
    $path = cve_db_path() unless defined $path && length $path;

    if (-d $path) {
        $path = "$path/cve_map.txt";
    }

    my @records = _load_mapping_file($path);

    my $include_legacy = exists $options{legacy}
        ? $options{legacy}
        : ($options{path} ? 0 : 1);

    if ($include_legacy) {
        my $legacy_path = $main::mepath
            ? "$main::mepath/exploit/db/comvul.txt"
            : File::Basename::dirname(Cwd::abs_path($path)) . '/comvul.txt';
        my @legacy = _load_legacy_comvul($legacy_path);

        my %curated;
        for my $record (@records) {
            $curated{ $record->{component_norm} . '|' . $record->{cve} } = 1;
        }
        for my $record (@legacy) {
            my $key = $record->{component_norm} . '|' . $record->{cve};
            push @records, $record unless $curated{$key};
        }
    }

    my %seen;
    my @deduplicated;
    for my $record (@records) {
        my $key = join('|',
            $record->{component_norm},
            $record->{cve},
            $record->{affected},
            $record->{source},
        );
        next if $seen{$key}++;
        push @deduplicated, $record;
    }

    @CACHE = @deduplicated;
    return \@CACHE;
}

sub cve_records {
    my @arguments = @_;
    return @{ cve_load_db(@arguments) };
}

sub _record_matches_component {
    my ($record, $component_normal) = @_;
    return 1 if $component_normal eq '' && $record->{component_norm} eq '';
    return 1 if $record->{component_norm} eq '*';
    for my $alias (@{ $record->{aliases} || [] }) {
        return 1 if $alias eq $component_normal;
    }
    return 0;
}

sub cve_map_component {
    my ($component, $version, @arguments) = @_;
    my %options;
    if (@arguments == 1 && ref($arguments[0]) eq 'HASH') {
        %options = %{ $arguments[0] };
    }
    elsif (@arguments == 1) {
        %options = (db => $arguments[0]);
    }
    else {
        %options = @arguments;
    }
    my $records = $options{records};
    if (!$records) {
        my %load_options;
        $load_options{path} = $options{db} if defined $options{db};
        $load_options{legacy} = $options{legacy} if exists $options{legacy};
        $records = cve_load_db(%load_options);
    }

    my $component_normal = normalize_component($component);
    my $parsed = parse_version($version);
    my @matched;
    my @evaluated;
    my @boundaries;
    my $known_component = 0;

    for my $record (@$records) {
        next unless _record_matches_component($record, $component_normal);
        $known_component = 1;

        if (!$parsed) {
            push @evaluated, { record => $record, matched => 0, checks => [] };
            next;
        }

        my ($matched, $checks, $record_boundaries) =
            _evaluate_record($record, $version, $parsed);
        push @evaluated, {
            record  => $record,
            matched => $matched,
            checks  => $checks,
        };
        push @boundaries, @$record_boundaries;

        if ($matched) {
            push @matched, {
                %$record,
                checks      => $checks,
                boundaries  => $record_boundaries,
            };
        }
    }

    my %best_by_cve;
    for my $match (@matched) {
        my $cve = $match->{cve};
        if (!exists $best_by_cve{$cve}
            || $match->{confidence_score} > $best_by_cve{$cve}{confidence_score}) {
            $best_by_cve{$cve} = $match;
        }
    }
    @matched = sort {
        $b->{confidence_score} <=> $a->{confidence_score}
            || $a->{cve} cmp $b->{cve}
    } values %best_by_cve;

    my $status = !$known_component ? 'component_unknown'
               : !$parsed         ? 'version_unknown'
               : @matched         ? 'matched'
               :                    'no_match';

    my ($overall_label, $overall_score) = ('none', 0);
    if (@matched) {
        $overall_label = $matched[0]{confidence};
        $overall_score = $matched[0]{confidence_score};
    }

    return {
        component        => $component,
        component_norm   => $component_normal,
        version          => $version,
        version_known    => $parsed ? 1 : 0,
        component_known  => $known_component,
        status           => $status,
        matched          => \@matched,
        evaluated        => \@evaluated,
        boundaries       => \@boundaries,
        confidence       => $overall_label,
        confidence_score => $overall_score,
    };
}

sub _display_component {
    my ($component) = @_;
    my $name = _trim($component);
    return 'unknown' unless length $name;
    return $name;
}

sub cve_format_mapping {
    my ($component, $version, $mapping, @arguments) = @_;
    my %options = @arguments;
    if (ref($component) eq 'HASH' && !defined $version) {
        $mapping   = $component;
        $component = $mapping->{component};
        $version   = $mapping->{version};
    }
    $mapping = cve_map_component($component, $version, %options) unless $mapping;

    my @lines;
    my $label = _display_component($component);
    my $shown_version = defined $version && length $version ? $version : 'unknown';
    push @lines, "CVE mapping for $label version $shown_version:";

    if ($mapping->{status} eq 'version_unknown') {
        push @lines, '  confidence: none';
        push @lines, '  basis: component version is unavailable; CVE ranges cannot be evaluated.';
        return join("\n", @lines) . "\n";
    }
    if ($mapping->{status} eq 'component_unknown') {
        push @lines, '  confidence: none';
        push @lines, '  basis: no version-range records exist for this component in the mapping database.';
        return join("\n", @lines) . "\n";
    }

    if (!@{ $mapping->{matched} }) {
        my $count = scalar @{ $mapping->{evaluated} };
        push @lines, '  no CVE matched (confidence: none)';
        push @lines, "  basis: evaluated $count CVE range(s); none contained version $version.";

        my %seen_boundary;
        for my $boundary (@{ $mapping->{boundaries} || [] }) {
            next if $seen_boundary{ $boundary->{cve} }++;
            push @lines, "  boundary: $boundary->{cve}: $boundary->{reason}.";
        }

        if ($options{include_checks}) {
            for my $item (@{ $mapping->{evaluated} }) {
                my $record = $item->{record};
                next unless @{ $item->{checks} };
                push @lines, "    evaluated $record->{cve} range $record->{affected}: "
                    . join('; ', @{ $item->{checks} });
            }
        }
        return join("\n", @lines) . "\n";
    }

    for my $match (@{ $mapping->{matched} }) {
        my $score = sprintf('%.2f', $match->{confidence_score});
        push @lines, "  [$match->{cve}] confidence: $match->{confidence} ($score)";
        push @lines, "    basis: affected range $match->{affected}; detected $version; "
            . join('; ', @{ $match->{checks} });
        for my $boundary (@{ $match->{boundaries} || [] }) {
            push @lines, "    boundary: $boundary->{cve}: $boundary->{reason}.";
        }
        push @lines, "    source: $match->{source}" if length $match->{source};
        push @lines, "    evidence: $match->{evidence}" if length $match->{evidence};
        push @lines, "    title: $match->{title}" if length $match->{title};
    }

    if ($options{include_checks}) {
        my %matched_cve = map { $_->{cve} => 1 } @{ $mapping->{matched} };
        for my $item (@{ $mapping->{evaluated} }) {
            my $record = $item->{record};
            next if $matched_cve{ $record->{cve} };
            next unless @{ $item->{checks} };
            push @lines, "    rejected $record->{cve} range $record->{affected}: "
                . join('; ', @{ $item->{checks} });
        }
    }

    return join("\n", @lines) . "\n";
}

sub cve_mapping_summary {
    my ($mapping) = @_;
    return {
        component        => $mapping->{component},
        version          => $mapping->{version},
        status           => $mapping->{status},
        confidence       => $mapping->{confidence},
        confidence_score => $mapping->{confidence_score},
        matches          => [
            map {
                {
                    cve              => $_->{cve},
                    affected         => $_->{affected},
                    confidence       => $_->{confidence},
                    confidence_score => $_->{confidence_score},
                    source           => $_->{source},
                    evidence         => $_->{evidence},
                    title            => $_->{title},
                    basis            => $_->{checks},
                }
            } @{ $mapping->{matched} }
        ],
        boundaries => [
            map {
                {
                    cve      => $_->{cve},
                    operator => $_->{condition}{op},
                    boundary => $_->{condition}{version},
                    reason   => $_->{reason},
                }
            } @{ $mapping->{boundaries} || [] }
        ],
    };
}

sub _json_encode {
    my ($value) = @_;
    eval { require JSON::PP; 1 } or return undef;
    return JSON::PP->new->canonical->pretty->encode($value);
}

sub run_cli {
    my (@arguments) = @_;
    my $component;
    my $version;
    my $db;
    my $json = 0;
    my $all = 0;

    while (@arguments) {
        my $argument = shift @arguments;
        if ($argument eq '--component' || $argument eq '-c') {
            $component = shift @arguments;
        }
        elsif ($argument =~ /^--component=(.*)$/) {
            $component = $1;
        }
        elsif ($argument eq '--version' || $argument eq '-v') {
            $version = shift @arguments;
        }
        elsif ($argument =~ /^--version=(.*)$/) {
            $version = $1;
        }
        elsif ($argument eq '--db' || $argument eq '-d') {
            $db = shift @arguments;
        }
        elsif ($argument =~ /^--db=(.*)$/) {
            $db = $1;
        }
        elsif ($argument eq '--json') {
            $json = 1;
        }
        elsif ($argument eq '--all' || $argument eq '--verbose') {
            $all = 1;
        }
        elsif ($argument eq '--help' || $argument eq '-h') {
            print "Usage: cve_mapper.pl --component com_example --version 1.2.3 [--db file] [--json] [--all]\n";
            return 0;
        }
        elsif (!defined $component) {
            $component = $argument;
        }
        elsif (!defined $version) {
            $version = $argument;
        }
    }

    if (!defined $component) {
        print "Usage: cve_mapper.pl --component com_example --version 1.2.3 [--db file] [--json] [--all]\n";
        return 1;
    }

    my $mapping = cve_map_component(
        $component,
        defined $version ? $version : '',
        db => $db,
    );

    if ($json) {
        my $encoded = _json_encode(cve_mapping_summary($mapping));
        if (defined $encoded) {
            print $encoded;
        }
        else {
            warn "JSON::PP is not available; falling back to text output\n";
            $json = 0;
        }
    }

    if (!$json) {
        print cve_format_mapping(
            $component,
            defined $version ? $version : '',
            $mapping,
            include_checks => $all,
        );
    }
    return 0;
}

package main;

unless (defined &main::cve_load_db) {
    sub cve_load_db                { JoomScan::CVE::cve_load_db(@_) }
    sub load_cve_db                { JoomScan::CVE::cve_load_db(@_) }
    sub cve_records                { JoomScan::CVE::cve_records(@_) }
    sub cve_map_component          { JoomScan::CVE::cve_map_component(@_) }
    sub map_component_cves         { JoomScan::CVE::cve_map_component(@_) }
    sub get_cve_mapping            { JoomScan::CVE::cve_map_component(@_) }
    sub get_cves_for_component     { JoomScan::CVE::cve_map_component(@_) }
    sub match_cves_for_component   { JoomScan::CVE::cve_map_component(@_) }
    sub cve_ranges_for_component   { JoomScan::CVE::cve_map_component(@_) }
    sub cve_format_mapping         { JoomScan::CVE::cve_format_mapping(@_) }
    sub format_cve_mapping         { JoomScan::CVE::cve_format_mapping(@_) }
    sub cve_mapping_summary        { JoomScan::CVE::cve_mapping_summary(@_) }
    sub cve_version_compare        { JoomScan::CVE::version_compare(@_) }
    sub parse_cve_version          { JoomScan::CVE::parse_version(@_) }
    sub parse_cve_range            { JoomScan::CVE::parse_range(@_) }
    sub normalize_cve_component    { JoomScan::CVE::normalize_component(@_) }
}

unless (caller) {
    exit JoomScan::CVE::run_cli(@ARGV);
}

1;

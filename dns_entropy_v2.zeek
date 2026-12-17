global entropy_threshold = 3.5;
global rate_threshold = 15;
global unique_threshold = 8;
global window_duration = 5sec;

global query_count: table[addr] of count &default=0;
global unique_subdomains: table[addr] of set[string];

event reset_counters()
{
    clear_table(query_count);
    clear_table(unique_subdomains);
    schedule window_duration { reset_counters() };
}

event zeek_init()
{
    schedule window_duration { reset_counters() };
}

function shannon_entropy(s: string): double
{
    local counts: table[string] of count;
    local len = |s|;
    if ( len == 0 )
        return 0.0;

    for ( ch in s )
    {
        if ( ch in counts )
            counts[ch] += 1;
        else
            counts[ch] = 1;
    }

    local ent = 0.0;
    for ( c in counts )
    {
        local p = counts[c] * 1.0 / len;
        ent -= p * ln(p) / ln(2.0);
    }
    return ent;
}

event dns_request(c: connection, msg: dns_msg, query: string, qtype: count, qclass: count)
{
    local src = c$id$orig_h;

    # Exclude the Resolver's own address — it re-originates every client's
    # forwarded query under its own IP, so from Sensor's vantage point it
    # looks like one extremely busy, high-diversity source. That's
    # infrastructure noise, not an endpoint of interest.
    if ( src == 10.0.0.10 )
        return;

    local entropy_flag = F;
    local max_entropy = 0.0;
    local labels = split_string(query, /\./);
    for ( i in labels )
    {
        local label = labels[i];
        if ( |label| > 10 )
        {
            local e = shannon_entropy(label);
            if ( e > max_entropy )
                max_entropy = e;
        }
    }
    if ( max_entropy > entropy_threshold )
        entropy_flag = T;

    query_count[src] += 1;
    local rate_flag = query_count[src] > rate_threshold;

    if ( src !in unique_subdomains )
        unique_subdomains[src] = set();
    add unique_subdomains[src][query];
    local unique_flag = |unique_subdomains[src]| > unique_threshold;

    local signal_count = 0;
    if ( entropy_flag ) ++signal_count;
    if ( rate_flag ) ++signal_count;
    if ( unique_flag ) ++signal_count;

    if ( signal_count >= 2 )
        print fmt("MULTI-SIGNAL ALERT src=%s query=%s entropy=%.2f rate=%d unique=%d signals=%d/3",
                   src, query, max_entropy, query_count[src], |unique_subdomains[src]|, signal_count);
}

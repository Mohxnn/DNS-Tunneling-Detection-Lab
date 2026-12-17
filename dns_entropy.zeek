global entropy_threshold = 3.5;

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
    local labels = split_string(query, /\./);
    for ( i in labels )
    {
        local label = labels[i];
        if ( |label| > 10 )
        {
            local e = shannon_entropy(label);
            if ( e > entropy_threshold )
                print fmt("HIGH-ENTROPY DNS LABEL src=%s query=%s label=%s entropy=%.2f", c$id$orig_h, query, label, e);
        }
    }
}

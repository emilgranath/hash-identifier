#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <regex.h>

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))

typedef struct
{
    char prefix[255];
    char algorithm[255];
    char description[255];
} PrefixRule;

typedef struct
{
    int length;
    char algorithms[10][255];
} HexRule;

typedef struct
{
    char algorithm[255];
    char confidence[32];
    char reason[255];
} HashCandidate;

PrefixRule prefixes[25] = {
    // Argon2 family — won the 2015 Password Hashing Competition
    {"$argon2id$", "Argon2id", "modern PHC string, the current standard"},
    {"$argon2i$", "Argon2i", "PHC string, side-channel-resistant variant"},
    {"$argon2d$", "Argon2d", "PHC string, GPU-resistant variant"},

    // bcrypt and its many variants — workhorse for the past 15 years
    {"$2y$", "bcrypt", "bcrypt PHC string, 2y variant (PHP)"},
    {"$2b$", "bcrypt", "bcrypt PHC string, 2b variant (current)"},
    {"$2a$", "bcrypt", "bcrypt PHC string, 2a variant (legacy)"},
    {"$2x$", "bcrypt", "bcrypt PHC string, 2x variant (legacy fix)"},

    // Unix crypt(3) family — what /etc/shadow uses on Linux
    {"$6$", "SHA-512 crypt", "Unix crypt(3) using SHA-512 (default on Linux)"},
    {"$5$", "SHA-256 crypt", "Unix crypt(3) using SHA-256"},
    {"$1$", "MD5 crypt", "Unix crypt(3) using MD5 (legacy, weak)"},

    /*
        Apache htpasswd MD5 variant — same MD5 family as $1$ above but
        with Apache's own salt-handling tweak. This is the format that
        `htpasswd -m` emits by default, which makes it FAR more common
        in the wild than the Unix $1$ form (every basic-auth tutorial
        ends with one of these in a .htpasswd file)
    */
    {"$apr1$", "Apache MD5-crypt", "Apache htpasswd MD5 variant (`htpasswd -m`)"},

    // yescrypt — newer Linux default in some distributions
    {"$y$", "yescrypt", "PHC string, modern Linux crypt successor"},

    // phpass — used by WordPress, phpBB, and other PHP apps
    {"$P$", "phpass", "WordPress / phpBB password hash"},
    {"$H$", "phpass", "phpBB-style phpass variant"},

    // Drupal 7
    {"$S$", "Drupal 7 (SHA-512)", "Drupal 7 PHC-style hash"},

    // scrypt as some implementations encode it
    {"$7$", "scrypt", "scrypt PHC-style hash"},

    // Django's default — recognizable by the algorithm name in the prefix
    {"pbkdf2_sha256$", "Django PBKDF2-SHA256", "Django default password hash"},
    {"pbkdf2_sha1$", "Django PBKDF2-SHA1", "Django legacy password hash"},
    {"bcrypt_sha256$", "Django bcrypt-SHA256", "Django bcrypt wrapper"},
    {"argon2$", "Django Argon2", "Django Argon2 wrapper"},

    // LDAP password schemes — base64 payload after the marker
    {"{SSHA}", "LDAP SSHA", "LDAP salted SHA-1 (base64 payload)"},
    {"{SHA}", "LDAP SHA", "LDAP SHA-1 (base64 payload)"},
    {"{SMD5}", "LDAP SMD5", "LDAP salted MD5 (base64 payload)"},
    {"{MD5}", "LDAP MD5", "LDAP MD5 (base64 payload)"},
    {"{CRYPT}", "LDAP CRYPT", "LDAP wrapping a crypt(3) hash"},
};

HexRule hexRules[9] = {
    /*
        16 hex chars = 8 bytes = 64 bits. This is the pre-MySQL-4.1
        OLD_PASSWORD() output — still produced today by MySQL's
        OLD_PASSWORD() SQL function for legacy compatibility, and
        still appears in CTFs and old MySQL breach dumps. The only
        other thing that produces 16 hex chars in a security context
        is a 64-bit CRC, which is rare enough that MySQL323 outranks it
    */
    {16, {"MySQL323", "CRC-64"}},
    // 32 hex chars = 16 bytes = 128 bits
    {32, {"MD5", "NTLM", "MD4", "RIPEMD-128"}},
    // 40 hex chars = 20 bytes = 160 bits
    {40, {"SHA-1", "RIPEMD-160"}},
    // 48 hex chars = 24 bytes = 192 bits
    {48, {"Tiger-192"}},
    // 56 hex chars = 28 bytes = 224 bits
    {56, {"SHA-224", "SHA3-224"}},
    // 64 hex chars = 32 bytes = 256 bits
    {64, {"SHA-256", "SHA3-256", "BLAKE2s-256", "RIPEMD-256"}},
    // 80 hex chars = 40 bytes = 320 bits (uncommon)
    {80, {"RIPEMD-320"}},
    // 96 hex chars = 48 bytes = 384 bits
    {96, {"SHA-384", "SHA3-384"}},
    // 128 hex chars = 64 bytes = 512 bits
    {128, {"SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"}},
};

int is_hex_string(const char *s)
{
    regex_t re;
    if (regcomp(&re, "^[[:xdigit:]]+$", REG_EXTENDED) != 0)
        return 0;
    
    int matches = regexec(&re, s, 0, NULL, 0) == 0;
    regfree(&re);
    return matches;
}

size_t identify(const char *input, HashCandidate *out, size_t max_out)
{
    size_t numMatches = 0;
    for(size_t i = 0; i < ARRAY_LEN(prefixes); i++)
    {
        PrefixRule rule = prefixes[i];
        size_t prefixLen = strlen(rule.prefix);

        if(strncmp(input, rule.prefix, prefixLen) == 0)
        {
            if(numMatches < max_out)
            {
                printf("Matches prefix: %s\n", prefixes[i].prefix);
                HashCandidate candidate = {0};
                snprintf(candidate.algorithm, sizeof candidate.algorithm, "%s", rule.algorithm);
                snprintf(candidate.confidence, sizeof candidate.confidence, "%s", "high");
                snprintf(candidate.reason, sizeof candidate.reason, "%s", rule.description);
                out[numMatches] = candidate;
                numMatches++;
            }
        }
    }

    if (is_hex_string(input))
    {
        for(size_t i = 0; i < ARRAY_LEN(hexRules); i++)
        {
            HexRule rule = hexRules[i];
            
            if (rule.length == strlen(input))
            {
                for(size_t j = 0; j < ARRAY_LEN(rule.algorithms); j++)
                {
                    HashCandidate candidate = {0};
                    if (numMatches < max_out && rule.algorithms[j] != NULL)
                    {
                        snprintf(candidate.algorithm, sizeof candidate.algorithm, "%s", rule.algorithms[j]);
                        snprintf(candidate.reason, sizeof candidate.reason, "%s matches length %d", rule.algorithms[j], rule.length);
                        if (j == 0)
                        {
                            snprintf(candidate.confidence, sizeof candidate.confidence, "%s", "medium");
                        }
                        else
                        {
                            snprintf(candidate.confidence, sizeof candidate.confidence, "%s", "low");
                        }
                        out[numMatches] = candidate;
                        numMatches++;
                    }
                }
            }
        }
    }

    return numMatches;
}

int main(int argc, char *argv[])
{
    char hashValue[255] = {' '};

    // Read the argc and check that there is a provided hash value
    if (argc != 2 || argv[1] == NULL)
    {
        fprintf(stderr, "Usage: %s <hash-value>\n", argv[0]);
        return EXIT_FAILURE;
    }

    if (argv[1] != NULL)
    {
        int copySuccess = snprintf(hashValue, sizeof hashValue, "%s", argv[1]);

        if (copySuccess < 0)
        {
            fprintf(stderr, "Error occured!");
            return EXIT_FAILURE;
        }
    }

    printf("%s\n", hashValue);

    printf("%d\n", is_hex_string(hashValue));

    HashCandidate results[10];

    size_t count = identify(hashValue, results, ARRAY_LEN(results));

    for(size_t i = 0; i < count; i++)
    {
        HashCandidate result = results[i];
        printf("Algorithm: %s\tConfidence: %s\tDescription: %s\n", result.algorithm, result.confidence, result.reason);
    }

    // Create method that takes said input and reads the string to check hash type
    return EXIT_SUCCESS;
}
#!/bin/bash
# Usage: texts.sh < file of NAME=text lines > texts.h
# The texts that a patched program uses, in a form that is drawn for each sensor: neither
# these texts nor the program itself are the same on two of them, for who compares them
set -eu
size=$(shuf -i 500-9000 -n 1)
mapfile -t key < <(od -An -v -tu1 -w1 -N "$size" /dev/urandom)
echo '#ifndef TEXTS_H'
echo '#define TEXTS_H'
echo 'struct text { unsigned short from, size; unsigned char coded[60]; };'
printf 'static const volatile unsigned char texts_key[] __attribute__((used)) = {'
printf '%d,' "${key[@]}"
echo '};'
while IFS= read -r pair; do
    text="${pair#*=}"
    [ "${#text}" -lt 60 ] || { echo "too long: $pair" >&2; exit 1; }
    from=$(shuf -i 0-$((size - 1)) -n 1)
    mapfile -t coded < <(od -An -v -tu1 -w1 -N 60 /dev/urandom)
    for ((i = 0; i < ${#text}; i++)); do
        printf -v byte '%d' "'${text:i:1}"
        coded[i]=$((byte ^ key[(from + i) % size]))
    done
    printf 'static const volatile struct text TEXT_%s __attribute__((unused)) = {%d,%d,{' "${pair%%=*}" "$from" "${#text}"
    printf '%d,' "${coded[@]}"
    echo '}};'
done
cat <<'C'
static inline __attribute__((unused)) const char *
read_text(char out[60], const volatile struct text *in)
{
	unsigned int i;

	for (i = 0; i < in->size; i++)
		out[i] = in->coded[i] ^ texts_key[(in->from + i) % sizeof(texts_key)];
	out[i] = '\0';
	return out;
}
#define TEXT(name) read_text((char[60]){0}, &TEXT_##name)
#endif
C

// Copyright 2017 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package asn1 contains supporting types for parsing and building ASN.1
// messages with the cryptobyte package.

module asn1

// Tag represents an ASN.1 identifier octet, consisting of a tag number
// (indicating a type) and class (such as context-specific or constructed).
//
// Methods in the cryptobyte package only support the low-tag-number form, i.e.
// a single identifier octet with bits 7-8 encoding the class and bits 1-6
// encoding the tag number.
export type Tag = uint8

const CLASS_CONSTRUCTED = 0x20
const CLASS_CONTEXT_SPECIFIC = 0x80

// Constructed returns t with the constructed class bit set.
export function (t: Tag).constructed() -> Tag {
    return t | CLASS_CONSTRUCTED
}

// ContextSpecific returns t with the context-specific class bit set.
export function (t: Tag).context_specific() -> Tag {
    return t | CLASS_CONTEXT_SPECIFIC
}

// The following is a list of standard tag and class combinations.
export const BOOLEAN = (1 as Tag)
export const INTEGER = (2 as Tag)
export const BIT_STRING = (3 as Tag)
export const OCTET_STRING = (4 as Tag)
export const NULL = (5 as Tag)
export const OBJECT_IDENTIFIER = (6 as Tag)
export const ENUM = (10 as Tag)
export const UTF8_STRING = (12 as Tag)
export const SEQUENCE = ((16 | CLASS_CONSTRUCTED) as Tag)
export const SET = ((17 | CLASS_CONSTRUCTED) as Tag)
export const PRINTABLE_STRING = (19 as Tag)
export const T61_STRING = (20 as Tag)
export const IA5_STRING = (22 as Tag)
export const UTC_TIME = (23 as Tag)
export const GENERALIZED_TIME = (24 as Tag)
export const GENERAL_STRING = (27 as Tag)

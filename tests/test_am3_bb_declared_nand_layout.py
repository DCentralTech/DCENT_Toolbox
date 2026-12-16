# SPDX-License-Identifier: GPL-3.0-only
"""Independent literal declaration fixture; no vendor payload or live device."""
import struct

NAND = '/ocp/target-module@50000000/gpmc@50000000/nand@0,0'
# Authored from named e55 Human / profile6a09 Source, never module constants.
ROWS = (
    ('partition@0', b'NAND.SPL\0', bytes.fromhex('0000000000020000')),
    ('partition@1', b'NAND.SPL.backup1\0', bytes.fromhex('0002000000020000')),
    ('partition@2', b'NAND.SPL.backup2\0', bytes.fromhex('0004000000020000')),
    ('partition@3', b'NAND.SPL.backup3\0', bytes.fromhex('0006000000020000')),
    ('partition@4', b'NAND.u-boot\0', bytes.fromhex('00080000001c0000')),
    ('partition@5', b'NAND.bootenv\0', bytes.fromhex('0024000000020000')),
    ('partition@6', b'NAND.fdt\0', bytes.fromhex('0026000000020000')),
    ('partition@7', b'NAND.kernel\0', bytes.fromhex('0028000000500000')),
    ('partition@8', b'NAND.root\0', bytes.fromhex('0080000001400000')),
    ('partition@9', b'NAND.config\0', bytes.fromhex('01c0000000200000')),
    ('partition@10', b'NAND.sig\0', bytes.fromhex('01e0000000200000')),
    ('partition@11', b'NAND.epickernel\0', bytes.fromhex('0200000002000000')),
    ('partition@12', b'NAND.epicdata\0', bytes.fromhex('0400000004000000')),
)
CELLS = (
    ('/', b'\0\0\0\1', b'\0\0\0\1'),
    ('/ocp', b'\0\0\0\1', b'\0\0\0\1'),
    ('/ocp/target-module@50000000', b'\0\0\0\1', b'\0\0\0\1'),
    ('/ocp/target-module@50000000/gpmc@50000000', b'\0\0\0\2', b'\0\0\0\1'),
    (NAND, b'\0\0\0\1', b'\0\0\0\1'),
)
STRINGS = b'#address-cells\0#size-cells\0label\0reg\0note\0'


def _word(value):
    return struct.pack('>I', value)


def _pad(value):
    return value + b'\0' * (-len(value) % 4)


def node(name, properties=(), children=()):
    out = _word(1) + _pad(name.encode('ascii') + b'\0')
    for key, value in properties:
        out += _word(3) + _word(len(value)) + _word(STRINGS.index(key.encode('ascii') + b'\0')) + _pad(value)
    return out + b''.join(children) + _word(2)


def fixture(rows=ROWS, cells=CELLS, *, partition_properties=None,
            extra_nand_children=(), unrelated=False, gap=0, duplicate_root_property=False):
    """Construct ordinary v17 bytes from independent literals, not Subject APIs."""
    bypath = {path: (address, size) for path, address, size in cells}
    parts = []
    for name, label, reg in rows:
        properties = [('label', label), ('reg', reg)]
        if partition_properties is not None:
            properties = partition_properties(name, properties)
        parts.append(node(name, properties))
    child = None
    chain = (
        ('', '/'), ('ocp', '/ocp'),
        ('target-module@50000000', '/ocp/target-module@50000000'),
        ('gpmc@50000000', '/ocp/target-module@50000000/gpmc@50000000'),
        ('nand@0,0', NAND),
    )
    for name, path in reversed(chain):
        properties = []
        if path in bypath:
            address, size = bypath[path]
            if address is not None:
                properties.append(('#address-cells', address))
            if size is not None:
                properties.append(('#size-cells', size))
        if path == '/' and duplicate_root_property:
            properties.append(('#address-cells', b'\0\0\0\1'))
        children = parts + list(extra_nand_children) if path == NAND else [child]
        if path == '/' and unrelated:
            children.append(node('unrelated@0', [('note', b'not a hardware identity\0')]))
        child = node(name, properties, children)
    structure = child + _word(9)
    strings_offset = 56 + len(structure) + gap
    header = struct.pack('>10I', 0xd00dfeed, strings_offset + len(STRINGS),
                         56, strings_offset, 40, 17, 16, 0, len(STRINGS), len(structure))
    return header + bytes(16) + structure + bytes(gap) + STRINGS


import dataclasses
import hashlib
import unittest

from dcent_toolbox.core.am3_bb_declared_nand_layout import (
    DeclaredNandLayoutError,
    inventory_epic_umcos_bb_declaration,
)
from dcent_toolbox.core.flattened_device_tree import FdtFormatError, parse_fdt


def changed_row(index, *, name=None, label=None, reg=None):
    rows = list(ROWS)
    previous = rows[index]
    rows[index] = (previous[0] if name is None else name,
                   previous[1] if label is None else label,
                   previous[2] if reg is None else reg)
    return tuple(rows)


class LiteralDeclaredNandTests(unittest.TestCase):
    def test_exact_thirteen_literal_path_label_and_reg_rows(self):
        data = fixture()
        report = inventory_epic_umcos_bb_declaration(data)
        self.assertEqual(report.profile_key, 'epic-umcos-bb-v1.26.3-13part-declaration/v1')
        self.assertEqual(report.dtb_sha256, hashlib.sha256(data).hexdigest())
        self.assertEqual(report.dtb_bytes, len(data))
        self.assertEqual(report.nand_path, NAND)
        expected = tuple((NAND + '/' + name, label, reg, *struct.unpack('>II', reg))
                         for name, label, reg in ROWS)
        actual = tuple((p.path, p.label_bytes, p.reg_bytes,
                        p.parent_relative_offset, p.declared_bytes) for p in report.partitions)
        self.assertEqual(actual, expected)
        self.assertTrue(report.declaration_only)
        self.assertTrue(report.nonoverlapping_in_declared_parent_space)

    def test_all_five_explicit_ancestor_contexts_are_retained(self):
        report = inventory_epic_umcos_bb_declaration(fixture())
        self.assertEqual(tuple((c.path, c.address_cells_bytes, c.size_cells_bytes)
                               for c in report.cell_context), CELLS)
        for c in report.cell_context:
            self.assertIn(('#address-cells', c.address_cells_bytes),
                          tuple((p.name, p.value) for p in c.node_properties))
            self.assertIn(('#size-cells', c.size_cells_bytes),
                          tuple((p.name, p.value) for p in c.node_properties))

    def test_kernel32_and_preserved_data64_are_distinct_spans(self):
        report = inventory_epic_umcos_bb_declaration(fixture())
        kernel, data = report.declared_epickernel, report.preserved_epicdata
        self.assertEqual((kernel.label, kernel.parent_relative_offset, kernel.declared_bytes,
                          kernel.end_exclusive), ('NAND.epickernel', 33554432, 33554432, 67108864))
        self.assertEqual((data.label, data.parent_relative_offset, data.declared_bytes,
                          data.end_exclusive), ('NAND.epicdata', 67108864, 67108864, 134217728))
        self.assertIsNot(kernel, data)
        self.assertNotEqual(kernel.declared_bytes, 100663296)

    def test_all_twelve_nonkernel_rows_are_preserved_without_device_binding(self):
        report = inventory_epic_umcos_bb_declaration(fixture())
        self.assertEqual(report.preserved_partitions,
                         tuple(p for p in report.partitions if p.label != 'NAND.epickernel'))
        self.assertEqual(len(report.preserved_partitions), 12)
        self.assertIn(report.preserved_epicdata, report.preserved_partitions)
        self.assertTrue(all(p.live_mtd_device is None for p in report.partitions))
        self.assertTrue(report.declared_epickernel.path.endswith('/partition@11'))
        self.assertFalse(report.node_suffix_is_live_mtd_number)

    def test_matching_declaration_grants_no_live_or_write_authority(self):
        report = inventory_epic_umcos_bb_declaration(fixture())
        self.assertEqual(dataclasses.asdict(report.authority), {
            'authenticated_artifact': False, 'live_hardware': False,
            'live_mtd_mapping': False, 'physical_geometry': False,
            'boot_hashing_or_thermal': False, 'installation_or_recovery': False,
            'device_write': False})
        for name in ('physical_bus_ranges_or_phandles_resolved', 'stock_or_lux_layout_alias',
                     'payload_or_bad_block_capacity_qualified'):
            self.assertIs(getattr(report, name), False)

    def test_report_context_partition_and_authority_are_frozen(self):
        report = inventory_epic_umcos_bb_declaration(fixture())
        for obj, field, value in ((report, 'profile_key', 'other'),
                                  (report.cell_context[0], 'path', '/other'),
                                  (report.partitions[0], 'declared_bytes', 1),
                                  (report.authority, 'device_write', True)):
            with self.subTest(field=field), self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(obj, field, value)
        self.assertIsInstance(report.partitions, tuple)
        self.assertIsInstance(report.cell_context, tuple)

    def test_reversed_wire_order_preserves_literal_report_and_records_wire_order(self):
        report = inventory_epic_umcos_bb_declaration(fixture(rows=tuple(reversed(ROWS))))
        self.assertEqual(tuple(p.path for p in report.partitions),
                         tuple(NAND + '/' + row[0] for row in ROWS))
        self.assertEqual(report.wire_partition_order,
                         tuple(NAND + '/' + row[0] for row in reversed(ROWS)))
        self.assertEqual(report.preserved_epicdata.declared_bytes, 67108864)

    def test_unrelated_nodes_are_allowed_without_authentication(self):
        plain = inventory_epic_umcos_bb_declaration(fixture())
        other = inventory_epic_umcos_bb_declaration(fixture(unrelated=True))
        self.assertEqual(plain.partitions, other.partitions)
        self.assertNotEqual(plain.dtb_sha256, other.dtb_sha256)
        self.assertFalse(other.authority.authenticated_artifact)

    def test_extra_leaf_property_is_preserved_as_uninterpreted_bytes(self):
        note = b'opaque\x00\xff'
        def extra(name, properties):
            return properties + [('note', note)] if name == 'partition@12' else properties
        report = inventory_epic_umcos_bb_declaration(fixture(partition_properties=extra))
        self.assertIn(('note', note), tuple((p.name, p.value) for p in report.preserved_epicdata.node_properties))
        self.assertFalse(report.authority.device_write)

    def test_all_four_strings_alignments_use_real_fdt_parser(self):
        for gap in range(4):
            with self.subTest(gap=gap):
                report = inventory_epic_umcos_bb_declaration(fixture(gap=gap))
                self.assertEqual(report.preserved_epicdata.reg_bytes, bytes.fromhex('0400000004000000'))

    def test_mutable_or_nonbytes_inputs_are_rejected(self):
        for data in (bytearray(b'not a DTB'), memoryview(b'not a DTB'), 'not a DTB', None):
            with self.subTest(type=type(data).__name__), self.assertRaises(DeclaredNandLayoutError):
                inventory_epic_umcos_bb_declaration(data)

    def test_changed_ancestry_is_not_a_suffix_or_model_alias(self):
        data = fixture().replace(b'gpmc@50000000\x00', b'gpmc@50000004\x00')
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(data)

    def test_missing_explicit_cell_context_never_inherits_defaults(self):
        for path, _, _ in CELLS:
            cells = tuple(row for row in CELLS if row[0] != path)
            with self.subTest(path=path), self.assertRaises(DeclaredNandLayoutError):
                inventory_epic_umcos_bb_declaration(fixture(cells=cells))

    def test_wrong_or_missing_cell_encodings_are_rejected_at_each_ancestor(self):
        for index, (path, address, size) in enumerate(CELLS):
            for replacement in ((None, size), (address, None), (bytes(4), size),
                                (b'\0\0\0\3', size), (address, b'\0\0\0\2'),
                                (address + b'\0\0\0\1', size)):
                cells = list(CELLS)
                cells[index] = (path, *replacement)
                with self.subTest(path=path, cells=replacement), self.assertRaises(DeclaredNandLayoutError):
                    inventory_epic_umcos_bb_declaration(fixture(cells=tuple(cells)))

    def test_extra_direct_nand_leaf_is_rejected(self):
        extra = node('partition@13', [('label', b'other\0'), ('reg', bytes.fromhex('0800000000020000'))])
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(extra_nand_children=(extra,)))

    def test_missing_partition_is_rejected(self):
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=ROWS[:-1]))

    def test_nested_descendant_is_not_an_allowed_partition(self):
        nested = node('container', (), (node('partition@12', [('label', ROWS[-1][1]), ('reg', ROWS[-1][2])]),))
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=ROWS[:-1], extra_nand_children=(nested,)))

    def test_hex_looking_node_suffix_is_not_a_decimal_path_alias(self):
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(11, name='partition@b')))

    def test_duplicate_sibling_node_is_rejected_by_genuine_parser(self):
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(fixture(rows=ROWS + (ROWS[0],)))
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_duplicate_property_is_rejected_by_genuine_parser(self):
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(fixture(duplicate_root_property=True))
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_changed_or_malformed_label_bytes_are_rejected(self):
        for label in (b'', b'\0', b'NAND.epicdata', b'NAND.epic\0data\0',
                      b'NAND.epicdata\xff\0', b'NAND.other\0', b'NAND.epicdata\0\0'):
            with self.subTest(label=label), self.assertRaises(DeclaredNandLayoutError):
                inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(12, label=label)))

    def test_duplicate_label_is_not_allowed_even_on_distinct_paths(self):
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(12, label=ROWS[11][1])))

    def test_missing_reg_is_rejected(self):
        def without_reg(name, properties):
            return [(k, v) for k, v in properties if k != 'reg'] if name == 'partition@12' else properties
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(partition_properties=without_reg))

    def test_short_long_zero_and_overflow_reg_cells_are_rejected(self):
        for reg in (bytes(4), bytes(12), bytes.fromhex('0400000000000000'), bytes.fromhex('fffffff000000020')):
            with self.subTest(reg=reg), self.assertRaises(DeclaredNandLayoutError):
                inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(12, reg=reg)))

    def test_overlapping_declared_spans_are_rejected(self):
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(12, reg=bytes.fromhex('0300000004000000'))))

    def test_stock96mib_alias_over_epicdata_is_rejected(self):
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=changed_row(11, reg=bytes.fromhex('0200000006000000'))))

    def test_swapping_kernel_data_reg_cells_does_not_match_profile(self):
        rows = list(ROWS)
        rows[11] = (ROWS[11][0], ROWS[11][1], ROWS[12][2])
        rows[12] = (ROWS[12][0], ROWS[12][1], ROWS[11][2])
        with self.assertRaises(DeclaredNandLayoutError):
            inventory_epic_umcos_bb_declaration(fixture(rows=tuple(rows)))

    def test_truncated_headers_and_structures_wrap_real_parser_error(self):
        data = fixture()
        for damaged in (b'', data[:39], data[:57], data[:-1]):
            with self.subTest(bytes=len(damaged)):
                with self.assertRaises(DeclaredNandLayoutError) as caught:
                    inventory_epic_umcos_bb_declaration(damaged)
                self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_bad_magic_wraps_real_parser_error(self):
        damaged = bytes(4) + fixture()[4:]
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(damaged)
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_missing_terminal_token_wraps_real_parser_error(self):
        data = bytearray(fixture())
        size = struct.unpack_from('>I', data, 36)[0]
        data[56 + size - 4:56 + size] = bytes(4)
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(bytes(data))
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_reservation_block_outside_snapshot_wraps_real_parser_error(self):
        data = bytearray(fixture())
        struct.pack_into('>I', data, 16, (len(data) + 15) & ~7)
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(bytes(data))
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)

    def test_one_mebibyte_input_bound_is_enforced_by_real_parser(self):
        padding = bytes(1024 * 1024)
        def extra(name, properties):
            return properties + [('note', padding)] if name == 'partition@12' else properties
        data = fixture(partition_properties=extra)
        self.assertGreater(len(data), 1024 * 1024)
        # The same literal structure is valid under the parser's ordinary2MiB
        # profile: rejection below measures the API's stricter total bound.
        self.assertEqual(parse_fdt(data).require_property(NAND + '/partition@12', 'note'), padding)
        with self.assertRaises(DeclaredNandLayoutError) as caught:
            inventory_epic_umcos_bb_declaration(data)
        self.assertIsInstance(caught.exception.__cause__, FdtFormatError)


if __name__ == '__main__':
    unittest.main()

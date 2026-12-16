# SPDX-FileCopyrightText: 2026 D-Central Technologies <dev@d-central.tech>
# SPDX-License-Identifier: GPL-3.0-only

"""S23 Hydro recognition through the real questionnaire and CLI handler."""
import argparse
import contextlib
import io
import json
import unittest
from unittest import mock

from dcent_toolbox.core import identify_miner as identify
from dcent_toolbox.core.dcentos_install_matrix import load_enablement_matrix
from dcent_toolbox.core.install_preflight import support_tier_for


class S23HydroQuestionnaireTests(unittest.TestCase):
    def answers(self, **changes):
        result = {
            'cooling': 'hydro',
            'series': 's23-generation',
            'control_board': 'amlogic',
            'model': 'S23 Hydro',
        }
        result.update(changes)
        return result

    def targets(self, answers):
        return [row.board_target for row in identify.identify_from_answers(answers).candidates]

    def test_existing_registered_hydro_product_has_recognition_hints(self):
        row = next(row for row in identify.iter_registry_candidates() if row.board_target == 'amlogic-s23')
        self.assertEqual(row.pretty_model, 'S23 Hydro')
        self.assertEqual(row.cooling, 'hydro')
        self.assertEqual(row.control_board, 'amlogic')

    def test_normal_hydro_answers_reach_the_existing_row(self):
        self.assertEqual(self.targets(self.answers()), ['amlogic-s23'])

    def test_published_and_sticker_spellings_reach_the_same_row(self):
        for model in ['S23 Hyd.', 'Antminer S23 Hyd.', 'S23 Hydro', 'Antminer S23 Hydro']:
            with self.subTest(model=model):
                self.assertEqual(self.targets(self.answers(model=model)), ['amlogic-s23'])

    def test_cli_json_handler_uses_the_same_real_questionnaire(self):
        from dcent_toolbox.cli.commands import identify as command
        parser = argparse.ArgumentParser()
        command.register(parser.add_subparsers(dest='cmd'))
        args = parser.parse_args(['identify', '--answers', 'cooling=hydro,series=s23-generation,control_board=amlogic,model=S23 Hyd.', '--json'])
        out = io.StringIO()
        with contextlib.redirect_stdout(out), self.assertRaises(SystemExit) as raised:
            command.run(args)
        self.assertEqual(raised.exception.code, 0)
        result = json.loads(out.getvalue())
        self.assertEqual([row['board_target'] for row in result['candidates']], ['amlogic-s23'])
        self.assertEqual(result['candidates'][0]['support_tier'], 'NO-PUBLISHED-ROUTE')
        self.assertEqual(result['answers']['control_board'], 'amlogic')

    def test_interactive_walk_keeps_unknown_controller_unanswered(self):
        answers = iter(['hydro', 's23-generation', 'S23 Hyd.', '3'])
        asked = []
        def ask(prompt, choices):
            value = next(answers)
            asked.append({'prompt': prompt, 'choices': choices, 'answer': value})
            return value
        result = identify.run_interactive(ask)
        self.assertEqual([row.board_target for row in result.candidates], ['amlogic-s23'])
        self.assertNotIn('control_board', result.answers)
        self.assertEqual(result.candidates[0].tier, 'NO-PUBLISHED-ROUTE')
        self.assertEqual(len(asked), 4)

    def test_xilinx_answer_does_not_create_an_unproved_route(self):
        self.assertEqual(self.targets(self.answers(control_board='xilinx')), [])

    def test_explicit_unknown_controller_stays_unknown(self):
        result = identify.identify_from_answers(self.answers(control_board='unsure'))
        self.assertEqual(result.answers['control_board'], 'unsure')
        self.assertTrue(all(row.board_target == 'amlogic-s23' for row in result.candidates))
        self.assertTrue(all(row.tier == 'NO-PUBLISHED-ROUTE' for row in result.candidates))

    def test_air_s23_is_not_changed_into_the_hydro_row(self):
        for cooling in ('air', 'hydro', 'unsure'):
            with self.subTest(cooling=cooling):
                self.assertNotIn('amlogic-s23', self.targets(self.answers(cooling=cooling, model='S23')))

    def test_exact_oem_only_products_report_their_evidence_gap(self):
        products = (
            ('Bitmain Antminer S23', 'Antminer S23 (air-cooled)', '00720250623222457867dpo2fjA606C2'),
            ('Antminer S23 XP Hydro', 'Antminer S23 XP Hyd. (hydro-cooled)', '00720260907175416377BcFLqXWu06D6'),
        )
        for model, description, archives_id in products:
            with self.subTest(model=model):
                result = identify.identify_from_answers(self.answers(model=model))
                self.assertEqual(result.candidates, [])
                self.assertIn(description, result.conflict)
                self.assertIn(archives_id, result.conflict)
                self.assertIn('exact controller marking or revision', result.conflict)
                self.assertIn('matching OEM firmware or recovery file', result.conflict)

    def test_interactive_s23_air_still_asks_for_the_exact_label(self):
        answers = iter(['air', 's23-generation', 'Antminer S23'])
        result = identify.run_interactive(lambda _prompt, _choices: next(answers))
        self.assertEqual(result.answers['model'], 'Antminer S23')
        self.assertEqual(result.candidates, [])
        self.assertIn('Antminer S23 (air-cooled)', result.conflict)

    def test_immersion_and_extended_s23_labels_do_not_inherit_manuals(self):
        for model in ('S23 Immersion', 'S23 XP Hydro Extra'):
            with self.subTest(model=model):
                result = identify.identify_from_answers(self.answers(model=model))
                self.assertEqual(result.candidates, [])
                self.assertNotIn('Bitmain product manual listing', result.conflict)

    def test_s23e_u2h_name_is_not_folded_into_s23_hydro(self):
        self.assertNotIn('amlogic-s23', self.targets(self.answers(cooling='unsure', model='S23e U2H')))

    def test_hint_is_exact_and_has_no_target_prefix_rule(self):
        self.assertEqual(identify._cooling_for('amlogic-s23-other'), 'air')
        self.assertEqual(identify._cooling_for('amlogic-s23e'), 'air')
        self.assertNotEqual(identify._pretty_model('amlogic-s23-other'), 'S23 Hydro')

    def test_u3s23h_row_has_its_exact_hydro_label(self):
        row = next(row for row in identify.iter_registry_candidates() if row.board_target == 'amlogic-u3s23h')
        self.assertEqual(row.pretty_model, 'U3S23H')
        self.assertEqual(row.cooling, 'hydro')
        self.assertEqual(row.tier, 'NO-PUBLISHED-ROUTE')

    def test_u3s23h_sticker_selects_only_its_controller_row(self):
        for model in ('U3S23H', 'Antminer U3S23H'):
            with self.subTest(model=model):
                self.assertEqual(self.targets(self.answers(model=model)), ['amlogic-u3s23h'])
                self.assertEqual(self.targets(self.answers(model=model, control_board='xilinx')), [])

    def test_install_tier_and_every_write_permission_remain_denied(self):
        row = next(row for row in load_enablement_matrix() if row.board_target == 'amlogic-s23')
        self.assertEqual(row.install_authorization, 'denied')
        self.assertFalse(row.public_beta_install)
        self.assertFalse(row.persistent_update_allowed)
        self.assertFalse(row.external_media_write_allowed)
        self.assertEqual(support_tier_for('amlogic-s23'), 'NO-PUBLISHED-ROUTE')

    def test_other_generation_still_uses_its_original_policy(self):
        result = identify.identify_from_answers({'series': 's9-generation', 'model': 'S9'})
        self.assertEqual(result.candidates[0].board_target, 'am1-s9')
        self.assertEqual(result.candidates[0].tier, support_tier_for('am1-s9'))

    def test_questionnaire_performs_no_network_lookup(self):
        with mock.patch('socket.create_connection', side_effect=AssertionError('network forbidden')), mock.patch('socket.getaddrinfo', side_effect=AssertionError('DNS forbidden')):
            identify.identify_from_answers(self.answers())


if __name__ == '__main__':
    unittest.main()

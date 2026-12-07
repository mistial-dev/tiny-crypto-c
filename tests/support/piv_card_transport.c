/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
/* Drive the existing contactless simulator from a Rust test process. */
#include "card_simulator.h"
#include "cavp.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char** argv)
{
  static tc_card_fixture fixture;
  static tc_card_simulator card;
  if (argc != 2 || tc_card_fixture_load(&fixture, argv[1]) != 0)
    return 1;
  tc_card_simulator_init(&card, &fixture, TC_PIV_CONTACTLESS);
  const TC_APDU_transport transport = tc_card_simulator_transport(&card);
  uint8_t command[TC_CARD_SIMULATOR_MAX_COMMAND], response[TC_CARD_SIMULATOR_MAX_ANSWER];
  char line[2 * sizeof command + 3];
  while (fgets(line, sizeof line, stdin)) {
    const size_t length = strcspn(line, "\r\n");
    if (line[length] == '\0')
      return 2;
    line[length] = '\0';
    size_t command_bytes;
    if (!tc_test_hex_decode(line, TC_TEST_HEX_FIELD, command, sizeof command, &command_bytes) ||
        !command_bytes)
      return 2;
    size_t received = 0;
    if (transport.transmit(transport.context, (TC_bytes){command, command_bytes},
                           (TC_buffer){response, sizeof response}, &received) != TC_OK)
      return 3;
    for (size_t i = 0; i < received; ++i)
      if (printf("%02x", (unsigned)response[i]) < 0)
        return 4;
    if (putchar('\n') == EOF || fflush(stdout) == EOF)
      return 4;
  }
  if (card.violations)
    fprintf(stderr, "card simulator: %s\n", card.violation);
  return ferror(stdin) || card.violations ? 5 : 0;
}

/* SPDX-FileCopyrightText: Mistial Dev
 * SPDX-License-Identifier: GPL-2.0-or-later */
#include <pico/stdlib.h>
#include <stdio.h>
#include <stdlib.h>

/* main of examples/signed_image.c, renamed by CMakeLists.txt. It returns
 * EXIT_SUCCESS when the signed image verifies and every altered input is
 * rejected. */
extern int signed_image_example(void);

/* Report on UART0. The LED stays on after success and blinks after failure. */
int main(void)
{
  stdio_init_all();
  gpio_init(PICO_DEFAULT_LED_PIN);
  gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);
  const bool passed = signed_image_example() == EXIT_SUCCESS;
  puts(passed ? "Signed image check passed" : "Signed image check failed");
  gpio_put(PICO_DEFAULT_LED_PIN, 1);
  for (;;) {
    if (!passed)
      gpio_xor_mask(1u << PICO_DEFAULT_LED_PIN);
    sleep_ms(150);
  }
}

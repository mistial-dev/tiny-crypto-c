/* SPDX-License-Identifier: GPL-2.0-or-later */
#include <pico/stdlib.h>
#include <stdint.h>
#include <stdio.h>

extern uint32_t tc_rust_pico_aes128(void);

int main(void)
{
  stdio_init_all();
  gpio_init(PICO_DEFAULT_LED_PIN);
  gpio_set_dir(PICO_DEFAULT_LED_PIN, GPIO_OUT);
  const bool passed = tc_rust_pico_aes128() == 1;
  puts(passed ? "AES-128 self-test passed" : "AES-128 self-test failed");
  gpio_put(PICO_DEFAULT_LED_PIN, 1);
  for (;;) {
    if (!passed)
      gpio_xor_mask(1u << PICO_DEFAULT_LED_PIN);
    sleep_ms(150);
  }
}

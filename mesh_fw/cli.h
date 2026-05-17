#pragma once

// call every loop() — reads Serial, dispatches commands
void cli_poll();

// print the help text
void cli_help();

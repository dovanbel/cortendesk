<?php

namespace App\Services\Directory;

use RuntimeException;

/** The directory gave no usable answer: unreachable, misconfigured or refused. */
class DirectoryUnavailable extends RuntimeException {}

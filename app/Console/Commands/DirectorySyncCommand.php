<?php

namespace App\Console\Commands;

use App\Services\Directory\DirectoryConfig;
use App\Services\Directory\DirectorySync;
use App\Services\Directory\DirectoryUnavailable;
use Illuminate\Console\Command;

/** Close accounts that are closed in Active Directory. Scheduled every two minutes. */
class DirectorySyncCommand extends Command
{
    protected $signature = 'cortendesk:directory-sync
        {--dry-run : Show what would change without changing it}
        {--force : Go ahead even if more accounts than the limit would be disabled}';

    protected $description = 'Disable console users whose Active Directory account is closed';

    public function handle(DirectorySync $sync): int
    {
        if (! DirectoryConfig::enabled()) {
            $this->info('Active Directory sign-in is off. Nothing to do.');

            return self::SUCCESS;
        }

        try {
            $result = $sync->run((bool) $this->option('dry-run'), (bool) $this->option('force'));
        } catch (DirectoryUnavailable $e) {
            $this->error('Nothing changed: '.$e->getMessage());

            return self::FAILURE;
        }

        $would = $this->option('dry-run') ? 'would be ' : '';
        foreach ($result['closed'] as $name) {
            $this->line("$name: {$would}disabled");
        }
        foreach ($result['opened'] as $name) {
            $this->line("$name: {$would}enabled again");
        }
        $this->info($result['checked'].' directory accounts checked.');

        return self::SUCCESS;
    }
}

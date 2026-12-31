// SPDX-License-Identifier: Apache-2.0
// CPU info and usage RPCs for the status overview page.
import { popen, readfile } from 'fs';

return {
	'luci-status': {
		getCPUBench: {
			call: function() {
				return { cpubench: readfile('/etc/bench.log') || '' };
			}
		},

		getCPUInfo: {
			call: function() {
				const cpuinfo = readfile('/proc/cpuinfo');
				const m = cpuinfo ? match(cpuinfo, /(^|\n)(Model Name|model name|Hardware|Processor)[ \t]*:[ \t]*([^\n]+)/) : null;
				return m?.[3] ? { cpuinfo: trim(m[3]) } : {};
			}
		},

		getCPUUsage: {
			call: function() {
				const fd = popen('top -n1 | awk \'/^CPU/ {printf("%d%", 100 - $8)}\'');
				if (!fd)
					return { cpuusage: '?' };

				let cpuusage = trim(fd.read('all')) || '?';
				fd.close();

				return { cpuusage };
			}
		}
	}
};

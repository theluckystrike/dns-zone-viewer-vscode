'use strict';
module.exports = {
  prefix: 'zovoDnsZone',
  triesKey: 'zovoDnsZone.proTrial',
  slot: '#protools',
  tools: [
    { id: 'auditEmailAuth', title: 'Audit DNS zone and SPF/DMARC security', command: 'zovoDnsZone.auditEmailAuth' },
    { id: 'diffZones', title: 'Compare two BIND zone files', command: 'zovoDnsZone.diffZones' },
    { id: 'exportRecordsCsv', title: 'Export DNS record inventory', command: 'zovoDnsZone.exportRecordsCsv' },
  ],
};

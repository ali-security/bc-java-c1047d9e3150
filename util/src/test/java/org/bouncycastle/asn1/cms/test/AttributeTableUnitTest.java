package org.bouncycastle.asn1.cms.test;

import java.util.HashMap;
import java.util.Hashtable;
import java.util.Map;
import java.util.Random;

import org.bouncycastle.asn1.ASN1EncodableVector;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Set;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSet;
import org.bouncycastle.asn1.DLSet;
import org.bouncycastle.asn1.cms.Attribute;
import org.bouncycastle.asn1.cms.AttributeTable;
import org.bouncycastle.util.Integers;
import org.bouncycastle.util.test.SimpleTest;

public class AttributeTableUnitTest 
    extends SimpleTest
{
    private static final ASN1ObjectIdentifier type1 = new ASN1ObjectIdentifier("1.1.1");
    private static final ASN1ObjectIdentifier type2 = new ASN1ObjectIdentifier("1.1.2");
    private static final ASN1ObjectIdentifier type3 = new ASN1ObjectIdentifier("1.1.3");
    
    public String getName()
    {
        return "AttributeTable";
    }
    
    public void performTest() 
        throws Exception
    {
        ASN1EncodableVector v = new ASN1EncodableVector();
        
        v.add(new Attribute(type1, new DERSet(type1)));
        v.add(new Attribute(type2, new DERSet(type2)));
        
        AttributeTable table = new AttributeTable(v);
        
        Attribute a = table.get(type1);
        if (a == null)
        {
            fail("type1 attribute not found.");
        }
        if (!a.getAttrValues().equals(new DERSet(type1)))
        {
            fail("wrong value retrieved for type1!");
        }
        
        a = table.get(type2);
        if (a == null)
        {
            fail("type2 attribute not found.");
        }
        if (!a.getAttrValues().equals(new DERSet(type2)))
        {
            fail("wrong value retrieved for type2!");
        }
        
        a = table.get(type3);
        if (a != null)
        {
            fail("type3 attribute found when none expected.");
        }
        
        ASN1EncodableVector vec = table.getAll(type1);
        if (vec.size() != 1)
        {
            fail("wrong vector size for type1.");
        }
        
        vec = table.getAll(type3);
        if (vec.size() != 0)
        {
            fail("wrong vector size for type3.");
        }
        
        vec = table.toASN1EncodableVector();
        if (vec.size() != 2)
        {
            fail("wrong vector size for single.");
        }
        
        Hashtable t = table.toHashtable();
        
        if (t.size() != 2)
        {
            fail("hashtable wrong size.");
        }
        
        // multiple
        
        v = new ASN1EncodableVector();
        
        v.add(new Attribute(type1, new DERSet(type1)));
        v.add(new Attribute(type1, new DERSet(type2)));
        v.add(new Attribute(type1, new DERSet(type3)));
        v.add(new Attribute(type2, new DERSet(type2)));
        
        table = new AttributeTable(v);
        
        a = table.get(type1);
        if (!a.getAttrValues().equals(new DERSet(type1)))
        {
            fail("wrong value retrieved for type1 multi get!");
        }
        
        vec = table.getAll(type1);
        if (vec.size() != 3)
        {
            fail("wrong vector size for multiple type1.");
        }
        
        a = (Attribute)vec.get(0);
        if (!a.getAttrValues().equals(new DERSet(type1)))
        {
            fail("wrong value retrieved for type1(0)!");
        }
        
        a = (Attribute)vec.get(1);
        if (!a.getAttrValues().equals(new DERSet(type2)))
        {
            fail("wrong value retrieved for type1(1)!");
        }
        
        a = (Attribute)vec.get(2);
        if (!a.getAttrValues().equals(new DERSet(type3)))
        {
            fail("wrong value retrieved for type1(2)!");
        }
        
        vec = table.getAll(type2);
        if (vec.size() != 1)
        {
            fail("wrong vector size for multiple type2.");
        }
        
        vec = table.toASN1EncodableVector();
        if (vec.size() != 4)
        {
            fail("wrong vector size for multiple.");
        }

        derivedTableTest();
        collidingTypeTest();
    }

    private void derivedTableTest()
    {
        ASN1EncodableVector v = new ASN1EncodableVector();
        v.add(new Attribute(type1, new DERSet(type1)));
        v.add(new Attribute(type1, new DERSet(type2)));
        AttributeTable base = new AttributeTable(v);

        AttributeTable derived = base.add(type1, type3);
        if (derived.getAll(type1).size() != 3)
        {
            fail("derived table should hold the added attribute");
        }
        if (base.getAll(type1).size() != 2)
        {
            fail("add() must not grow the table it was derived from");
        }
        if (base.remove(type1).size() != 0 || base.size() != 2)
        {
            fail("remove() must not touch the table it was derived from");
        }

        Hashtable copy = base.toHashtable();
        if (copy.size() != 1 || !(copy.get(type1) instanceof java.util.Vector))
        {
            fail("toHashtable() should key a repeated type on its OID with a Vector of the values");
        }
        if (new AttributeTable(copy).getAll(type1).size() != 2)
        {
            fail("Hashtable round trip lost attributes");
        }
    }

    /**
     * The table is built from a message's attributes before anything is verified, so a block of
     * attribute types sharing one hash code must still index in linear time.
     */
    private void collidingTypeTest()
        throws Exception
    {
        ASN1ObjectIdentifier[] oids = collidingOIDs(15);
        int n = oids.length;
        for (int i = 1; i != n; i++)
        {
            isTrue("hash codes should coincide", oids[0].hashCode() == oids[i].hashCode());
        }

        ASN1EncodableVector attrs = new ASN1EncodableVector(n);
        for (int i = 0; i != n; i++)
        {
            attrs.add(new Attribute(oids[i], new DERSet(DERNull.INSTANCE)));
        }
        ASN1Set attrSet = ASN1Set.getInstance(new DLSet(attrs).getEncoded());

        long start = System.currentTimeMillis();
        AttributeTable table = new AttributeTable(attrSet);
        long elapsed = System.currentTimeMillis() - start;

        isTrue("attribute count", table.size() == n);
        isTrue("last attribute lookup", table.get(oids[n - 1]) != null);
        isTrue("absent attribute lookup", table.get(type1) == null);
        isTrue("colliding types took " + elapsed + "ms", elapsed < 3000L);
    }

    /**
     * 2^log2n distinct OIDs under 1.3 whose ASN1ObjectIdentifier.hashCode() values coincide. In this
     * version the hash is the String hash of the dotted identifier, so two equal-length arcs with the
     * same String hash (found by a birthday search) can be chosen independently at every position and
     * every combination gives the same hash.
     */
    private static ASN1ObjectIdentifier[] collidingOIDs(int log2n)
    {
        String[] pair = collidingArcs(new Random(1));

        ASN1ObjectIdentifier[] oids = new ASN1ObjectIdentifier[1 << log2n];
        for (int x = 0; x < oids.length; x++)
        {
            StringBuffer id = new StringBuffer("1.3");
            for (int i = log2n - 1; i >= 0; i--)
            {
                id.append('.').append(pair[(x >> i) & 1]);
            }
            id.append(".1.4");
            oids[x] = new ASN1ObjectIdentifier(id.toString());
        }

        return oids;
    }

    private static String[] collidingArcs(Random rnd)
    {
        Map seen = new HashMap();
        for (;;)
        {
            StringBuffer b = new StringBuffer(12);
            b.append((char)('1' + rnd.nextInt(9)));
            for (int i = 1; i < 12; i++)
            {
                b.append((char)('0' + rnd.nextInt(10)));
            }
            String arc = b.toString();
            Integer h = Integers.valueOf(arc.hashCode());
            String prev = (String)seen.get(h);
            if (prev != null && !prev.equals(arc))
            {
                return new String[]{ prev, arc };
            }
            seen.put(h, arc);
        }
    }

    public static void main(
        String[]    args)
    {
        runTest(new AttributeTableUnitTest());
    }
}

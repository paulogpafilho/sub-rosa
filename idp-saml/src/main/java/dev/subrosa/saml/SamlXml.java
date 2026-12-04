package dev.subrosa.saml;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.util.HashSet;
import javax.xml.XMLConstants;
import javax.xml.namespace.QName;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.w3c.dom.Element;
import org.xml.sax.helpers.DefaultHandler;

/** Bounded, offline XML parsing and OpenSAML object construction. */
public final class SamlXml {
  /** Maximum decoded request or uploaded metadata size. */
  public static final int MAX_BYTES = 65536;

  static {
    try {
      InitializationService.initialize();
    } catch (Exception exception) {
      throw new ExceptionInInitializerError(exception);
    }
  }

  private SamlXml() {}

  /** Parses with DTDs, external entities, XInclude and external schema access disabled. */
  public static XMLObject read(byte[] xml) {
    if (xml == null || xml.length == 0 || xml.length > MAX_BYTES) {
      throw new IllegalArgumentException("Invalid SAML document size");
    }
    try {
      var factory = DocumentBuilderFactory.newInstance();
      factory.setNamespaceAware(true);
      factory.setXIncludeAware(false);
      factory.setExpandEntityReferences(false);
      factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
      factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
      factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
      factory.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");
      factory.setAttribute("http://www.oracle.com/xml/jaxp/properties/maxElementDepth", "32");
      factory.setAttribute("http://www.oracle.com/xml/jaxp/properties/elementAttributeLimit", "32");
      var builder = factory.newDocumentBuilder();
      builder.setErrorHandler(new DefaultHandler());
      builder.setEntityResolver(
          (publicId, systemId) -> {
            throw new org.xml.sax.SAXException("External XML resources are forbidden");
          });
      var root = builder.parse(new ByteArrayInputStream(xml)).getDocumentElement();
      var ids = new HashSet<String>();
      var elements = root.getElementsByTagNameNS("*", "*");
      checkId(root, ids);
      for (int index = 0; index < elements.getLength(); index++) {
        checkId((Element) elements.item(index), ids);
      }
      var unmarshaller = XMLObjectSupport.getUnmarshaller(root);
      if (unmarshaller == null) {
        throw new IllegalArgumentException("Unsupported SAML document");
      }
      return unmarshaller.unmarshall(root);
    } catch (Exception exception) {
      // Do not propagate parser diagnostics containing untrusted XML or URLs.
      throw new IllegalArgumentException("Invalid SAML XML");
    }
  }

  /** Serializes a marshalled OpenSAML object without adding formatting to signed XML. */
  public static String write(XMLObject value) {
    try {
      var factory = TransformerFactory.newInstance();
      factory.setFeature(XMLConstants.FEATURE_SECURE_PROCESSING, true);
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
      factory.setAttribute(XMLConstants.ACCESS_EXTERNAL_STYLESHEET, "");
      var transformer = factory.newTransformer();
      transformer.setOutputProperty("omit-xml-declaration", "yes");
      var output = new StringWriter();
      transformer.transform(
          new DOMSource(XMLObjectSupport.marshall(value)), new StreamResult(output));
      return output.toString();
    } catch (Exception exception) {
      throw new IllegalStateException("Cannot serialize SAML message");
    }
  }

  /** Builds a registered OpenSAML object with the supplied element name. */
  @SuppressWarnings("unchecked")
  public static <T extends XMLObject> T build(QName name) {
    return (T) XMLObjectSupport.buildXMLObject(name);
  }

  private static void checkId(Element element, HashSet<String> ids) {
    if (element.hasAttribute("ID") && !ids.add(element.getAttribute("ID"))) {
      throw new IllegalArgumentException("Duplicate XML identifier");
    }
  }
}
